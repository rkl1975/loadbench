//! Milestone M5 CLI E2E and example spec validation tests (`REM-14`).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_m5_e2e_{label}_{}_{}_{id}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("create TempDir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write_file(&self, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(&p, contents).expect("write file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn loadbench_bin() -> &'static str {
    env!("CARGO_BIN_EXE_loadbench")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("locate repo root")
}

fn run_cli(args: &[&str], cwd: Option<&Path>) -> (Option<i32>, String, String) {
    let mut cmd = Command::new(loadbench_bin());
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out: Output = cmd.output().expect("spawn loadbench binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn validate_m5_examples_across_feature_builds() {
    let root = repo_root();

    let (mixed_code, mixed_out, mixed_err) = run_cli(
        &[
            "validate",
            "--allow-unresolved-env",
            "examples/mixed-journey.yaml",
        ],
        Some(&root),
    );
    if cfg!(all(feature = "protocols", feature = "http3")) {
        assert_eq!(
            mixed_code,
            Some(0),
            "stdout={mixed_out}\nstderr={mixed_err}"
        );
    } else {
        assert_eq!(
            mixed_code,
            Some(3),
            "stdout={mixed_out}\nstderr={mixed_err}"
        );
    }

    for example in ["examples/grpc-streaming.yaml", "examples/graphql-sse.yaml"] {
        let (code, out, err) = run_cli(
            &["validate", "--allow-unresolved-env", example],
            Some(&root),
        );
        if cfg!(feature = "protocols") {
            assert_eq!(code, Some(0), "{example}: stdout={out}\nstderr={err}");
        } else {
            assert_eq!(code, Some(3), "{example}: stdout={out}\nstderr={err}");
        }
    }
}

#[test]
fn init_from_graphql_sdl_validates_and_rejects_mutation_only() {
    let dir = TempDir::new("gql");
    let sdl = dir.write_file(
        "schema.graphql",
        "type Query { ping: String user(id: ID!): User } type User { id: ID! } type Mutation { reset: Boolean } type Subscription { ticks: Int }",
    );
    let out_yaml = dir.path().join("gql.yaml");
    let (code, stdout, stderr) = run_cli(
        &[
            "init",
            "--from-graphql",
            sdl.to_str().unwrap(),
            "-o",
            out_yaml.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    let yaml_text = std::fs::read_to_string(&out_yaml).unwrap();
    assert!(yaml_text.contains("weight: 0"), "{yaml_text}");
    assert!(yaml_text.contains("graphql_mutations"), "{yaml_text}");

    let (val_code, val_out, val_err) = run_cli(
        &[
            "validate",
            "--allow-unresolved-env",
            out_yaml.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(val_code, Some(0), "stdout={val_out}\nstderr={val_err}");

    let mut_only = dir.write_file("mut_only.graphql", "type Mutation { wipe: Boolean }");
    let (mut_code, _, mut_err) = run_cli(
        &["init", "--from-graphql", mut_only.to_str().unwrap()],
        None,
    );
    assert_eq!(mut_code, Some(3), "stderr={mut_err}");
}

#[test]
fn init_from_proto_validates_or_gates_on_protocols_and_rejects_network_flags() {
    let root = repo_root();
    let dir = TempDir::new("proto");
    let proto = root.join("examples/proto/events.proto");
    let out_yaml = dir.path().join("proto.yaml");

    let (code, stdout, stderr) = run_cli(
        &[
            "init",
            "--from-proto",
            proto.to_str().unwrap(),
            "--proto-include",
            root.join("examples/proto").to_str().unwrap(),
            "-o",
            out_yaml.to_str().unwrap(),
        ],
        None,
    );
    if cfg!(feature = "protocols") {
        assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
        let generated = std::fs::read_to_string(&out_yaml).unwrap();
        assert!(generated.contains("mode: bidi_streaming"), "{generated}");
        assert!(generated.contains("max_messages: 10"), "{generated}");

        let (val_code, val_out, val_err) = run_cli(
            &[
                "validate",
                "--allow-unresolved-env",
                out_yaml.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(val_code, Some(0), "stdout={val_out}\nstderr={val_err}");
    } else {
        assert_eq!(code, Some(3), "stdout={stdout}\nstderr={stderr}");
    }

    let (net_code, _, net_err) = run_cli(
        &[
            "init",
            "--from-proto",
            proto.to_str().unwrap(),
            "--allow-loopback",
        ],
        None,
    );
    assert_eq!(net_code, Some(3), "stderr={net_err}");
}

#[test]
fn init_from_insomnia_and_bruno_validate_and_scrub_secrets() {
    let dir = TempDir::new("collections");

    // Insomnia v4 with `; charset=utf-8` MIME parameters & templated GraphQL variables.
    let insomnia = dir.write_file(
        "insomnia.json",
        serde_json::json!({
            "_type": "export",
            "__export_format": 4,
            "resources": [
                { "_id": "wrk", "_type": "workspace", "parentId": null, "name": "Demo" },
                { "_id": "r1", "_type": "request", "parentId": "wrk", "name": "Login",
                  "method": "POST", "url": "https://api.example.com/login?q=hello world",
                  "body": { "mimeType": "application/json; charset=utf-8",
                            "text": "{\"user\":\"a\",\"password\":\"insomnia-secret-1\"}" } },
                { "_id": "r2", "_type": "request", "parentId": "wrk", "name": "Gql",
                  "method": "POST", "url": "https://api.example.com/graphql",
                  "body": { "mimeType": "application/graphql; charset=utf-8",
                            "text": "{\"query\":\"query Q { ok }\",\"operationName\":\"{{op_name}}\",\"variables\":\"{\\\"id\\\": {{uid}}}\"}" } }
            ]
        })
        .to_string(),
    );
    let ins_out = dir.path().join("insomnia.yaml");
    let (code, stdout, stderr) = run_cli(
        &[
            "init",
            "--from-insomnia",
            insomnia.to_str().unwrap(),
            "-o",
            ins_out.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    let ins_yaml = std::fs::read_to_string(&ins_out).unwrap();
    assert!(!ins_yaml.contains("insomnia-secret-1"), "{ins_yaml}");
    assert!(ins_yaml.contains("${PASSWORD}"), "{ins_yaml}");
    assert!(ins_yaml.contains("${OP_NAME}"), "{ins_yaml}");
    assert!(ins_yaml.contains("${UID}"), "{ins_yaml}");

    let (val_code, val_out, val_err) = run_cli(
        &[
            "validate",
            "--allow-unresolved-env",
            ins_out.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(val_code, Some(0), "stdout={val_out}\nstderr={val_err}");

    // Bruno collection directory with environments/ ignored.
    let bruno_dir = dir.path().join("bruno");
    dir.write_file(
        "bruno/environments/prod.bru",
        "vars {\n  api_key: bruno-env-secret-999\n}\n",
    );
    dir.write_file(
        "bruno/auth/folder.bru",
        "headers {\n  X-API-Key: folder-secret-888\n}\n",
    );
    dir.write_file(
        "bruno/auth/health.bru",
        "meta {\n  name: Health\n  type: http\n}\nget {\n  url: https://api.example.com/health\n}\n",
    );
    let bruno_out = dir.path().join("bruno.yaml");
    let (b_code, b_stdout, b_stderr) = run_cli(
        &[
            "init",
            "--from-bruno",
            bruno_dir.to_str().unwrap(),
            "-o",
            bruno_out.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(b_code, Some(0), "stdout={b_stdout}\nstderr={b_stderr}");
    let bruno_yaml = std::fs::read_to_string(&bruno_out).unwrap();
    assert!(!bruno_yaml.contains("bruno-env-secret-999"), "{bruno_yaml}");
    assert!(!bruno_yaml.contains("folder-secret-888"), "{bruno_yaml}");
    assert!(bruno_yaml.contains("${API_KEY}"), "{bruno_yaml}");

    let (b_val_code, b_val_out, b_val_err) = run_cli(
        &[
            "validate",
            "--allow-unresolved-env",
            bruno_out.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(
        b_val_code,
        Some(0),
        "stdout={b_val_out}\nstderr={b_val_err}"
    );
}

#[cfg(feature = "protocols")]
#[tokio::test]
async fn cli_smoke_and_run_mixed_http_and_graphql_ws_journey() {
    use futures_util::{SinkExt, StreamExt};
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    // 1. Mock HTTP login server.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo(stream);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("Content-Type", "application/json")
                            .body(Full::new(bytes::Bytes::from_static(
                                br#"{"token":"tok_m5_cli_e2e_123"}"#,
                            )))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    // 2. Mock graphql-transport-ws server.
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_srv = tokio::spawn(async move {
        while let Ok((sock, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                #[allow(clippy::result_large_err)]
                let negotiate = |req: &http::Request<()>, mut resp: http::Response<()>| {
                    if let Some(proto) = req.headers().get("sec-websocket-protocol").cloned() {
                        resp.headers_mut().insert("sec-websocket-protocol", proto);
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(sock, negotiate).await else {
                    return;
                };
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    let msg: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                    match msg["type"].as_str() {
                        Some("connection_init") => {
                            let _ = ws
                                .send(Message::Text(
                                    serde_json::json!({ "type": "connection_ack" })
                                        .to_string()
                                        .into(),
                                ))
                                .await;
                        }
                        Some("subscribe") => {
                            let _ = ws
                                .send(Message::Text(
                                    serde_json::json!({
                                        "id": "1",
                                        "type": "next",
                                        "payload": { "data": { "tick": 1 } }
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                            let _ = ws
                                .send(Message::Text(
                                    serde_json::json!({ "id": "1", "type": "complete" })
                                        .to_string()
                                        .into(),
                                ))
                                .await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let dir = TempDir::new("mixed_run");
    let spec_path = dir.write_file(
        "mixed.yaml",
        format!(
            r#"
version: "1"
kind: "mixed"
target: "http://{http_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
scenarios:
  - name: "journey"
    steps:
      - name: "login"
        post: "/login"
        json: {{ user: "demo" }}
        extract:
          token: {{ path: "$.token", secret: true }}
        checks:
          - status: 200
      - name: "sub"
        target: "ws://{ws_addr}"
        ws:
          path: "/graphql"
          subprotocol: "graphql-transport-ws"
          connection_init: {{ authorization: "Bearer {{{{token}}}}" }}
          graphql:
            query: "subscription {{ tick }}"
          max_events: 1
        checks:
          - min_events: 1
            graphql_no_errors: true
"#
        ),
    );
    let report_path = dir.path().join("report.json");

    let spec_arg = spec_path.to_str().unwrap().to_string();
    let report_arg = report_path.to_str().unwrap().to_string();

    let (smoke_code, smoke_out, smoke_err) = tokio::task::spawn_blocking(move || {
        run_cli(&["run", "--allow-loopback", "--smoke", &spec_arg], None)
    })
    .await
    .unwrap();
    assert_eq!(
        smoke_code,
        Some(0),
        "stdout={smoke_out}\nstderr={smoke_err}"
    );
    assert!(!smoke_out.contains("tok_m5_cli_e2e_123"), "{smoke_out}");

    let spec_arg2 = spec_path.to_str().unwrap().to_string();
    let (run_code, run_out, run_err) = tokio::task::spawn_blocking(move || {
        run_cli(
            &[
                "run",
                "--allow-loopback",
                "--no-tui",
                "--output-json",
                &report_arg,
                &spec_arg2,
            ],
            None,
        )
    })
    .await
    .unwrap();
    assert_eq!(run_code, Some(0), "stdout={run_out}\nstderr={run_err}");
    let report = std::fs::read_to_string(&report_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(parsed["summary"]["http_req_failed"], 0, "{report}");
    assert!(parsed["summary"]["http_reqs_total"].as_u64().unwrap_or(0) >= 2);

    http_srv.abort();
    ws_srv.abort();
}

#[test]
fn validate_rejects_full_url_step_paths_violating_allow_hosts() {
    let dir = TempDir::new("allow_hosts_full_url");

    // Works across all feature builds (including slim --no-default-features).
    let http_path = dir.write_file(
        "http_fullurl_allowhosts.yaml",
        r#"
version: "1"
kind: "mixed"
target: "https://allowed.example.com"
safety:
  allow_hosts: ["allowed.example.com"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "http://evil.example.com:8080/secret"
"#,
    );
    let (code, stdout, stderr) = run_cli(&["validate", http_path.to_str().unwrap()], None);
    assert_eq!(code, Some(3), "stdout={stdout}\nstderr={stderr}");
    assert!(stderr.contains("allow_hosts"), "stderr={stderr}");

    // Probe D2: ws.path / sse.path / http3 get: full-URL allow_hosts check when features enabled.
    if cfg!(all(feature = "protocols", feature = "http3")) {
        let spec_path = dir.write_file(
            "fullurl_allowhosts.yaml",
            r#"
version: "1"
kind: "mixed"
target: "https://allowed.example.com"
safety:
  allow_hosts: ["allowed.example.com"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - ws:
          path: "wss://evil.example.com:8443/ws"
      - sse:
          path: "https://evil2.example.com:9443/sse"
      - protocol: "http3"
        get: "https://evil3.example.com:7443/h3"
"#,
        );
        let (code, stdout, stderr) = run_cli(&["validate", spec_path.to_str().unwrap()], None);
        assert_eq!(code, Some(3), "stdout={stdout}\nstderr={stderr}");
        assert!(stderr.contains("allow_hosts"), "stderr={stderr}");
    }
}

#[cfg(feature = "protocols")]
struct TokioIo<T>(T);

#[cfg(feature = "protocols")]
impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, &mut tbuf) {
                std::task::Poll::Ready(Ok(())) => tbuf.filled().len(),
                other => return other,
            }
        };
        unsafe {
            buf.advance(n);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "protocols")]
impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.0), cx)
    }
}
