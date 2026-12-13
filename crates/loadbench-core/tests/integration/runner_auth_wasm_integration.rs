//! M9 runner wiring: `auth.aws_sigv4` TransportAuth signing (#147) and WASM hooks (#154)
//! against an in-process loopback HTTP mock. No network, fake credentials only.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use loadbench_core::config::{EnvOptions, ProcessEnv, Spec, validate_str_with_env};
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::safety::{
    EffectivePolicy, OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use tokio::net::TcpListener;

type Recorded = Arc<Mutex<Vec<Vec<(String, String)>>>>;

struct Io<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for Io<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        // SAFETY: tokio's ReadBuf only writes initialized bytes into the uninit slice and
        // `filled` reports how many; we advance the hyper cursor by exactly that amount.
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, &mut tbuf) {
                std::task::Poll::Ready(Ok(())) => tbuf.filled().len(),
                other => return other,
            }
        };
        // SAFETY: `n` bytes were initialized by the read above.
        unsafe { buf.advance(n) };
        std::task::Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for Io<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn spawn_server() -> (SocketAddr, Recorded, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = Arc::clone(&recorded);
    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let rec = Arc::clone(&rec);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rec = Arc::clone(&rec);
                    async move {
                        let headers = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_ascii_lowercase(),
                                    v.to_str().unwrap_or_default().to_owned(),
                                )
                            })
                            .collect();
                        rec.lock().unwrap().push(headers);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(Io(tcp), svc).await;
            });
        }
    });
    (addr, recorded, handle)
}

fn policy(spec: &Spec) -> (EffectivePolicy, SsrfPolicy) {
    let operator = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let effective = operator.intersect(&spec.safety);
    let ssrf = SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: Some(Vec::new()),
        ..SsrfPolicy::default()
    };
    (effective, ssrf)
}

fn transport() -> TransportConfig {
    TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(2),
            graceful_stop: Duration::from_millis(500),
        },
        ..Default::default()
    }
}

fn parse(yaml: &str) -> Spec {
    validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid spec")
        .spec
        .expect("materialized")
}

async fn build(
    spec: Spec,
    options: RunnerOptions,
) -> Result<ScenarioRunner, loadbench_core::engine::RunnerError> {
    let (effective, ssrf) = policy(&spec);
    ScenarioRunner::new_with_options(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        transport(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        16,
        options,
    )
    .await
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn aws_sigv4_static_credentials_sign_runner_requests() {
    let (addr, recorded, server) = spawn_server().await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
auth:
  aws_sigv4:
    region: "us-east-1"
    service: "execute-api"
    access_key_id: "AKIDEXAMPLE"
    secret_access_key: "test-secret-not-real"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s"
    steps:
      - get: "/items?b=2&a=1"
"#
    );
    let runner = build(parse(&yaml), RunnerOptions::default())
        .await
        .expect("build runner");
    let smoke = runner.run_smoke().await.expect("run_smoke");
    assert!(smoke.passed, "smoke failed: {smoke:?}");

    let reqs = recorded.lock().unwrap().clone();
    assert!(!reqs.is_empty());
    for headers in &reqs {
        let authz = header(headers, "authorization").expect("signed Authorization header");
        assert!(
            authz.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"),
            "{authz}"
        );
        assert!(
            authz.contains("/us-east-1/execute-api/aws4_request"),
            "{authz}"
        );
        assert!(authz.contains("SignedHeaders="), "{authz}");
        assert!(authz.contains("Signature="), "{authz}");
        assert!(!authz.contains("test-secret-not-real"));
        let date = header(headers, "x-amz-date").expect("x-amz-date");
        assert_eq!(date.len(), 16, "{date}");
    }
    server.abort();
}

#[cfg(feature = "wasm-hooks")]
mod wasm {
    use std::collections::BTreeMap;

    use base64::Engine as _;
    use loadbench_core::engine::RunnerError;
    use loadbench_core::scripting::WasmHookError;

    use super::*;

    fn set_header_module() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (import "loadbench" "req_set_header" (func $set (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) "x-wasm")
                (data (i32.const 16) "ok")
                (func (export "before_request") (result i32)
                    (drop (call $set (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 2)))
                    i32.const 0))"#,
        )
        .expect("valid wat")
    }

    fn yaml(addr: SocketAddr, hook: &str) -> String {
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  before_request:
{hook}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s"
    steps:
      - get: "/wasm"
"#
        )
    }

    #[tokio::test]
    async fn wasm_inline_before_request_mutates_requests() {
        let (addr, recorded, server) = spawn_server().await;
        let b64 = base64::engine::general_purpose::STANDARD.encode(set_header_module());
        let spec = parse(&yaml(addr, &format!("    wasm_inline: \"{b64}\"")));
        loadbench_core::engine::validate_spec_wasm_hooks(&spec, &Redactor::new())
            .expect("static wasm validation");
        let runner = build(spec, RunnerOptions::default().with_allow_scripting(false))
            .await
            .expect("rhai off must not block wasm hooks");
        let smoke = runner.run_smoke().await.expect("run_smoke");
        assert!(smoke.passed, "smoke failed: {smoke:?}");
        let reqs = recorded.lock().unwrap().clone();
        assert!(!reqs.is_empty());
        for headers in &reqs {
            assert_eq!(header(headers, "x-wasm"), Some("ok"));
        }
        server.abort();
    }

    #[tokio::test]
    async fn preloaded_wasm_path_is_used_and_missing_paths_fail_closed() {
        let (addr, recorded, server) = spawn_server().await;
        let path = "hooks/not-on-disk.wasm";
        let spec = parse(&yaml(addr, &format!("    wasm_path: \"{path}\"")));

        let mut modules = BTreeMap::new();
        modules.insert(path.to_string(), Arc::<[u8]>::from(set_header_module()));
        let runner = build(
            spec.clone(),
            RunnerOptions::default().with_preloaded_wasm_modules(modules),
        )
        .await
        .expect("preloaded module");
        assert!(runner.run_smoke().await.expect("smoke").passed);
        assert_eq!(header(&recorded.lock().unwrap()[0], "x-wasm"), Some("ok"));

        let err = build(
            spec.clone(),
            RunnerOptions::default().with_preloaded_wasm_modules(BTreeMap::new()),
        )
        .await
        .err()
        .expect("missing preloaded module");
        assert!(err.to_string().contains("not pre-loaded"), "{err}");

        let err = build(spec, RunnerOptions::default().with_allow_wasm(false))
            .await
            .err()
            .expect("allow_wasm=false rejects");
        assert!(matches!(
            err,
            RunnerError::WasmHook(WasmHookError::McpSandboxRejected)
        ));
        server.abort();
    }

    #[tokio::test]
    async fn invalid_module_errors_do_not_echo_module_bytes() {
        let (addr, _recorded, server) = spawn_server().await;
        // Valid base64, invalid wasm: a recognisable marker must never be echoed back.
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"MARKER-not-a-wasm-module");
        let spec = parse(&yaml(addr, &format!("    wasm_inline: \"{b64}\"")));
        let err = build(spec, RunnerOptions::default())
            .await
            .err()
            .expect("invalid module");
        let msg = err.to_string();
        assert!(matches!(err, RunnerError::WasmHook(_)), "{msg}");
        assert!(!msg.contains("MARKER"), "{msg}");
        assert!(!msg.contains(&b64), "{msg}");
        server.abort();
    }
}
