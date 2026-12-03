//! Offline mock-server tests for the `sse.llm` prompt/corpus preset (M6 #116): provider request
//! bodies rendered per VU iteration from CSV / JSONL / NDJSON datasets, and the deterministic
//! `char/4` input-token fallback recorded by the LLM choke point.
#![cfg(feature = "llm")]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::engine::llm_exec::LlmRunTotals;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct TestHyperIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        unsafe {
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Captured `(path, content-type, body)` of every request.
type Captured = Arc<Mutex<Vec<(String, Option<String>, Bytes)>>>;

/// Answers every request with a short OpenAI-chat stream that carries **no** `usage`, so input
/// tokens fall back to the request-body estimate.
async fn spawn_capturing_server() -> (SocketAddr, Captured) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Captured = Arc::default();
    let sink = captured.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let sink = sink.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let sink = sink.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let ctype = req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        sink.lock().unwrap().push((path, ctype, body));
                        let sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from_static(sse.as_bytes())))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
            });
        }
    });
    (addr, captured)
}

async fn build_runner(yaml: &str) -> ScenarioRunner {
    let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff = op.intersect(&Default::default());
    let ssrf = SsrfPolicy {
        allow_loopback: Some(eff.cidrs.allow_loopback_ports.clone()),
        ..Default::default()
    };
    let transport = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(5),
            graceful_stop: Duration::from_millis(500),
        },
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    ScenarioRunner::new(spec, eff, Some(ssrf), Redactor::new(), transport, dns, 16)
        .await
        .unwrap()
}

async fn try_build_runner(yaml: &str) -> Result<ScenarioRunner, String> {
    let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .map_err(|e| e.to_string())?
        .spec
        .unwrap();
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff = op.intersect(&Default::default());
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    ScenarioRunner::new(
        spec,
        eff,
        None,
        Redactor::new(),
        TransportConfig::default(),
        dns,
        16,
    )
    .await
    .map_err(|e| e.to_string())
}

fn dataset(name: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("lb_m6_116_{}_{name}", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}

fn spec_yaml(addr: SocketAddr, dataset: &Path, profile: &str, path: &str, llm: &str) -> String {
    format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
feeders:
  prompts:
    path: "{dataset}"
    mode: "unique"
    on_exhausted: "stop"
phases:
  - name: "corpus"
    executor: "constant-vus"
    vus: 1
    duration: "10s"
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "{path}"
          profile: "{profile}"
          llm: {llm}
"#,
        dataset = dataset.display()
    )
}

fn bodies(captured: &Captured) -> Vec<Value> {
    captured
        .lock()
        .unwrap()
        .iter()
        .map(|(_, ctype, body)| {
            assert_eq!(ctype.as_deref(), Some("application/json"));
            serde_json::from_slice(body).expect("rendered body is valid JSON")
        })
        .collect()
}

/// `ceil((system chars + prompt chars) / 4)` summed over the corpus.
fn expected_input_tokens(system: &str, prompts: &[&str]) -> u64 {
    prompts
        .iter()
        .map(|p| ((system.chars().count() + p.chars().count()) as u64).div_ceil(4))
        .sum()
}

async fn run_corpus(yaml: &str) -> LlmRunTotals {
    let runner = build_runner(yaml).await;
    let summary = runner.run(false).await.unwrap();
    assert!(summary.http_reqs_total >= 1, "{summary:?}");
    runner.llm_totals()
}

const CSV_PROMPTS: [&str; 3] = [
    "Summarise \"Hamlet\", briefly.",
    "Line one\nline two",
    r"Escape \ backslash and {{not_a_var}}",
];

#[tokio::test]
async fn csv_corpus_renders_one_openai_chat_body_per_iteration() {
    let (addr, captured) = spawn_capturing_server().await;
    let csv = dataset(
        "prompts.csv",
        "id,question\n1,\"Summarise \"\"Hamlet\"\", briefly.\"\n2,\"Line one\nline two\"\n3,Escape \\ backslash and {{not_a_var}}\n",
    );
    let yaml = spec_yaml(
        addr,
        &csv,
        "openai_chat",
        "/v1/chat/completions",
        r#"{ model: "test-model", system_prompt: "Be brief.", prompt_dataset: "prompts", prompt_column: "question", max_tokens: 64, temperature: 0.2, tools: [ { name: "lookup", description: "Find a fact", parameters: { type: "object", properties: { q: { type: "string" } }, required: ["q"] } } ] }"#,
    );
    let totals = run_corpus(&yaml).await;
    let bodies = bodies(&captured);
    assert_eq!(bodies.len(), 3, "one request per dataset row");
    for (body, prompt) in bodies.iter().zip(CSV_PROMPTS) {
        assert_eq!(body["model"], "test-model");
        assert_eq!(body["stream"], true);
        assert_eq!(body["stream_options"], json!({ "include_usage": true }));
        assert_eq!(body["max_tokens"], 64);
        assert_eq!(body["temperature"], json!(0.2));
        assert_eq!(
            body["messages"],
            json!([
                { "role": "system", "content": "Be brief." },
                { "role": "user", "content": prompt }
            ])
        );
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["function"]["name"], "lookup");
        assert_eq!(
            body["tools"][0]["function"]["parameters"]["required"],
            json!(["q"])
        );
    }
    assert_eq!(totals.calls, 3);
    assert_eq!(totals.prompt_tokens, 0, "server sent no usage");
    // Tool schemas are part of the prompt: their compact JSON counts towards every call.
    let tools_chars = bodies[0]["tools"].to_string().chars().count();
    let expected: u64 = CSV_PROMPTS
        .iter()
        .map(|p| {
            (("Be brief.".chars().count() + p.chars().count() + tools_chars) as u64).div_ceil(4)
        })
        .sum();
    assert_eq!(totals.input_tokens, expected, "char/4 fallback");
    let _ = std::fs::remove_file(csv);
}

#[tokio::test]
async fn jsonl_and_ndjson_corpora_render_anthropic_and_responses_bodies() {
    let lines = [
        r#"{"prompt": "What is 2+2?", "id": 1}"#,
        r#"{"prompt": "Quote: \"to be\"", "id": 2}"#,
    ];
    let prompts = ["What is 2+2?", "Quote: \"to be\""];
    for (file, profile, path) in [
        ("prompts.jsonl", "anthropic_messages", "/v1/messages"),
        ("prompts.ndjson", "openai_responses", "/v1/responses"),
    ] {
        let (addr, captured) = spawn_capturing_server().await;
        let data = dataset(file, &format!("{}\n", lines.join("\n")));
        let yaml = spec_yaml(
            addr,
            &data,
            profile,
            path,
            r#"{ model: "test-model", system_prompt: "Answer.", prompt_dataset: "prompts", max_tokens: 32 }"#,
        );
        let totals = run_corpus(&yaml).await;
        let bodies = bodies(&captured);
        assert_eq!(bodies.len(), 2, "{profile}");
        for (body, prompt) in bodies.iter().zip(prompts) {
            assert_eq!(body["model"], "test-model");
            assert_eq!(body["stream"], true);
            if profile == "anthropic_messages" {
                assert_eq!(body["system"], "Answer.");
                assert_eq!(body["max_tokens"], 32);
                assert_eq!(
                    body["messages"],
                    json!([{ "role": "user", "content": prompt }])
                );
            } else {
                assert_eq!(body["instructions"], "Answer.");
                assert_eq!(body["max_output_tokens"], 32);
                assert_eq!(
                    body["input"],
                    json!([{ "role": "user", "content": prompt }])
                );
            }
        }
        assert_eq!(totals.calls, 2, "{profile}");
        assert_eq!(
            totals.input_tokens,
            expected_input_tokens("Answer.", &prompts),
            "{profile}"
        );
        let _ = std::fs::remove_file(data);
    }
}

#[tokio::test]
async fn gemini_preset_puts_generation_config_in_the_body_and_model_in_the_path() {
    let (addr, captured) = spawn_capturing_server().await;
    let data = dataset("gemini.jsonl", "{\"prompt\": \"Hi\"}\n");
    let yaml = spec_yaml(
        addr,
        &data,
        "gemini_sse",
        "/v1beta/models/test-model:streamGenerateContent?alt=sse",
        r#"{ prompt_dataset: "prompts", max_tokens: 16, temperature: 1.0, extra_body: { generationConfig: { topP: 0.5 } } }"#,
    );
    let totals = run_corpus(&yaml).await;
    let bodies = bodies(&captured);
    assert_eq!(bodies.len(), 1);
    assert_eq!(
        bodies[0],
        json!({
            "contents": [{ "role": "user", "parts": [{ "text": "Hi" }] }],
            "generationConfig": { "topP": 0.5, "maxOutputTokens": 16, "temperature": 1.0 }
        })
    );
    assert_eq!(
        captured.lock().unwrap()[0].0,
        "/v1beta/models/test-model:streamGenerateContent"
    );
    assert_eq!(totals.input_tokens, 1, "ceil(2 / 4)");
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn missing_csv_prompt_column_fails_before_any_request() {
    let csv = dataset("nocol.csv", "id,text\n1,hello\n");
    let yaml = format!(
        r#"
version: "1"
kind: "llm"
target: "http://127.0.0.1:9"
feeders:
  prompts:
    path: "{}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "chat"
    steps:
      - sse:
          path: "/v1/chat/completions"
          llm: {{ model: "m", prompt_dataset: "prompts" }}
"#,
        csv.display()
    );
    let err = match try_build_runner(&yaml).await {
        Ok(_) => panic!("runner accepted a CSV without the prompt column"),
        Err(e) => e,
    };
    assert!(err.contains("no column 'prompt'"), "{err}");
    assert!(err.contains("id, text"), "{err}");
    let _ = std::fs::remove_file(csv);
}
