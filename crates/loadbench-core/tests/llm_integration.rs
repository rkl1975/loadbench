//! Deterministic mock-LLM SSE suite (#114, ADR-0012, decision D6).
//!
//! Two layers share one scripted `hyper` mock server (`MockLlm`):
//!
//! * **Simulated clock** (`#[tokio::test(start_paused = true)]`): the server and a `hyper`
//!   client talk over an in-memory `tokio::io::duplex` pipe, so virtual time only advances
//!   through the server's scheduled `sleep_until`s. Arrivals are timestamped with
//!   `tokio::time::Instant::now().into_std()` and fed through the production `SseFramer` ->
//!   `LlmObserver` (provider decoder + accumulator) -> `LlmCallOutcome::timings()` ->
//!   `LlmRunStats` path. TTFT/ITL/TPOT must land within **±2 ms** of the schedule.
//! * **Live loopback** (real clock, real TCP on `127.0.0.1`): requests go through the engine's
//!   single LLM choke point (`engine::llm_exec::run_llm_call`) or a full `ScenarioRunner` run.
//!   TTFT/ITL/TPOT must land within **25 ms** of the server's scheduled delays; `429` +
//!   `Retry-After` is counted as rate-limited, contributes no billable tokens (`$0`), and is
//!   retried only when the scenario's `retry_on` lists `429`.
//!
//! The server schedules frames against absolute deadlines (`base + at_ms`, `base` = request
//! received), so scheduling jitter never accumulates across frames. Every test owns its server
//! and runtime, so the suite is stable under `RUST_TEST_THREADS=1` and in parallel.
#![cfg(feature = "llm")]

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body, Frame};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{
    EnvOptions, LlmCustomPaths, LlmProfile, ProcessEnv, validate_str_with_env,
};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::engine::llm_exec::{BudgetedSink, LlmRunStats, NoopLlmSink, run_llm_call};
use loadbench_core::engine::retry::{
    AttemptOutcome, BackoffStrategy, RetryPolicy, execute_with_retry,
};
use loadbench_core::protocols::llm::{
    LlmCallOutcome, LlmObserver, LlmStreamSpec, StreamEnd, TokenSource,
};
use loadbench_core::protocols::llm_tools::ToolSchemaSet;
use loadbench_core::protocols::{ProtocolConnector, SseConfig, SseFramer, SseObserver};
use loadbench_core::safety::{
    CostLedger, LlmCostRule, ModelPricing, OperatorCliOverrides, OperatorPolicy, Redactor,
    SsrfPolicy,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TlsOptions, TransportConfig, TransportTimeouts,
};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// Simulated-clock tolerance (acceptance criterion 1).
const SIM_TOLERANCE_MS: f64 = 2.0;
/// Live loopback tolerance (acceptance criterion 2).
const LIVE_TOLERANCE_MS: f64 = 25.0;

// ---------------------------------------------------------------------------------------------
// Scripted mock LLM server
// ---------------------------------------------------------------------------------------------

/// One SSE frame emitted `at_ms` after the server finished reading the request.
#[derive(Debug, Clone)]
struct Sched {
    at_ms: u64,
    event: Option<&'static str>,
    data: String,
}

fn at(at_ms: u64, data: impl Into<String>) -> Sched {
    Sched {
        at_ms,
        event: None,
        data: data.into(),
    }
}

fn named(at_ms: u64, event: &'static str, data: impl Into<String>) -> Sched {
    Sched {
        at_ms,
        event: Some(event),
        data: data.into(),
    }
}

#[derive(Debug, Clone)]
enum Reply {
    /// `200 text/event-stream`, frames emitted on schedule, body ends after the last frame.
    Stream(Vec<Sched>),
    /// `429` with `Retry-After` and a small JSON error body.
    RateLimited { retry_after: &'static str },
    /// The first `n` requests get a `429` with `Retry-After`, later ones the stream.
    RateLimitFirst {
        n: usize,
        retry_after: &'static str,
        then: Vec<Sched>,
    },
}

/// Route table plus a per-path log of request arrival instants (server side).
struct MockLlm {
    routes: HashMap<&'static str, Reply>,
    hits: Mutex<HashMap<String, Vec<tokio::time::Instant>>>,
}

impl MockLlm {
    fn new(routes: impl IntoIterator<Item = (&'static str, Reply)>) -> Arc<Self> {
        Arc::new(Self {
            routes: routes.into_iter().collect(),
            hits: Mutex::new(HashMap::new()),
        })
    }

    fn hits(&self, path: &str) -> Vec<tokio::time::Instant> {
        self.hits
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    fn rate_limited(
        retry_after: &'static str,
    ) -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
        Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("retry-after", retry_after)
            .header("content-type", "application/json")
            .body(
                Full::new(Bytes::from_static(
                    br#"{"error":{"type":"rate_limit_error","message":"slow down"}}"#,
                ))
                .boxed(),
            )
            .unwrap()
    }

    fn stream(
        frames: Vec<Sched>,
    ) -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(64);
        let base = tokio::time::Instant::now();
        tokio::spawn(async move {
            for f in frames {
                tokio::time::sleep_until(base + Duration::from_millis(f.at_ms)).await;
                let mut wire = String::new();
                if let Some(ev) = f.event {
                    wire.push_str("event: ");
                    wire.push_str(ev);
                    wire.push('\n');
                }
                wire.push_str("data: ");
                wire.push_str(&f.data);
                wire.push_str("\n\n");
                if tx.send(Ok(Frame::data(Bytes::from(wire)))).await.is_err() {
                    return;
                }
            }
            // Dropping `tx` ends the body right after the last scheduled frame.
        });
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(BodyExt::boxed(StreamBody::new(
                tokio_stream::wrappers::ReceiverStream::new(rx),
            )))
            .unwrap()
    }
}

struct TestHyperIo<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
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

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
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

/// Serve one HTTP/1.1 connection (TCP or in-memory duplex) from `mock`'s route table.
async fn serve_conn<I>(io: I, mock: Arc<MockLlm>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
        let mock = Arc::clone(&mock);
        async move {
            let path = req.uri().path().to_owned();
            let _ = req.into_body().collect().await;
            let hit_no = {
                let mut hits = mock.hits.lock().unwrap();
                let v = hits.entry(path.clone()).or_default();
                v.push(tokio::time::Instant::now());
                v.len()
            };
            let resp = match mock.routes.get(path.as_str()) {
                Some(Reply::Stream(frames)) => MockLlm::stream(frames.clone()),
                Some(Reply::RateLimited { retry_after }) => MockLlm::rate_limited(retry_after),
                Some(Reply::RateLimitFirst {
                    n,
                    retry_after,
                    then,
                }) => {
                    if hit_no <= *n {
                        MockLlm::rate_limited(retry_after)
                    } else {
                        MockLlm::stream(then.clone())
                    }
                }
                None => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()).boxed())
                    .unwrap(),
            };
            Ok::<_, Infallible>(resp)
        }
    });
    let _ = http1::Builder::new()
        .serve_connection(TestHyperIo(io), svc)
        .await;
}

async fn spawn_live_server(mock: Arc<MockLlm>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let _ = tcp.set_nodelay(true);
            tokio::spawn(serve_conn(tcp, Arc::clone(&mock)));
        }
    });
    addr
}

// ---------------------------------------------------------------------------------------------
// Provider scripts
// ---------------------------------------------------------------------------------------------

/// Content-delta offsets (ms) shared by the simulated per-profile scripts, the end-of-stream
/// offset, and the server-reported completion tokens.
const SIM_DELTAS: [u64; 4] = [50, 80, 130, 145];
const SIM_END: u64 = 160;
const SIM_COMPLETION: u64 = 7;

fn openai_chat_script(deltas: &[u64], end: u64, completion: u64) -> Vec<Sched> {
    let words = ["Hel", "lo", " wor", "ld", "!", " :)"];
    let mut v: Vec<Sched> = deltas
        .iter()
        .zip(words)
        .map(|(t, w)| {
            at(
                *t,
                json!({"choices":[{"index":0,"delta":{"content":w}}]}).to_string(),
            )
        })
        .collect();
    v.push(at(
        end,
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],
               "usage":{"prompt_tokens":12,"completion_tokens":completion,
                        "prompt_tokens_details":{"cached_tokens":4}}})
        .to_string(),
    ));
    v.push(at(end, "[DONE]"));
    v
}

fn openai_responses_script() -> Vec<Sched> {
    let mut v = vec![named(
        5,
        "response.created",
        r#"{"type":"response.created","response":{"id":"resp_1"}}"#,
    )];
    for (t, w) in SIM_DELTAS.iter().zip(["Hel", "lo", " wor", "ld"]) {
        v.push(named(
            *t,
            "response.output_text.delta",
            json!({"type":"response.output_text.delta","output_index":0,"delta":w}).to_string(),
        ));
    }
    v.push(named(
        SIM_END,
        "response.completed",
        json!({"type":"response.completed","response":{"status":"completed",
               "output":[{"type":"message"}],
               "usage":{"input_tokens":12,"output_tokens":SIM_COMPLETION}}})
        .to_string(),
    ));
    v
}

fn anthropic_script() -> Vec<Sched> {
    let mut v = vec![named(
        5,
        "message_start",
        r#"{"type":"message_start","message":{"usage":{"input_tokens":12,"output_tokens":1}}}"#,
    )];
    for (t, w) in SIM_DELTAS.iter().zip(["Hel", "lo", " wor", "ld"]) {
        v.push(named(
            *t,
            "content_block_delta",
            json!({"type":"content_block_delta","index":0,
                   "delta":{"type":"text_delta","text":w}})
            .to_string(),
        ));
    }
    v.push(named(
        SIM_END,
        "message_delta",
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},
               "usage":{"output_tokens":SIM_COMPLETION}})
        .to_string(),
    ));
    v.push(named(SIM_END, "message_stop", r#"{"type":"message_stop"}"#));
    v
}

fn gemini_script() -> Vec<Sched> {
    let mut v: Vec<Sched> = SIM_DELTAS
        .iter()
        .zip(["Hel", "lo", " wor", "ld"])
        .map(|(t, w)| {
            at(
                *t,
                json!({"candidates":[{"content":{"role":"model","parts":[{"text":w}]},"index":0}]})
                    .to_string(),
            )
        })
        .collect();
    v.push(at(
        SIM_END,
        json!({"candidates":[{"content":{"role":"model","parts":[]},"finishReason":"STOP","index":0}],
               "usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":SIM_COMPLETION}})
        .to_string(),
    ));
    v
}

fn custom_paths() -> LlmCustomPaths {
    LlmCustomPaths {
        content: Some("$.token.text".into()),
        finish_reason: Some("$.done_reason".into()),
        prompt_tokens: Some("$.stats.in".into()),
        completion_tokens: Some("$.stats.out".into()),
        ..Default::default()
    }
}

fn custom_script() -> Vec<Sched> {
    let mut v: Vec<Sched> = SIM_DELTAS
        .iter()
        .zip(["Hel", "lo", " wor", "ld"])
        .map(|(t, w)| at(*t, json!({"token":{"text":w}}).to_string()))
        .collect();
    v.push(at(
        SIM_END,
        json!({"done_reason":"stop","stats":{"in":12,"out":SIM_COMPLETION}}).to_string(),
    ));
    v
}

/// OpenAI Chat streaming `tool_calls`: one valid call (`city`) and one schema-invalid call.
fn openai_tool_script(offsets: [u64; 4]) -> Vec<Sched> {
    vec![
        at(
            offsets[0],
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":"}}]}}]}"#,
        ),
        at(
            offsets[1],
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"Oslo\"}"}}]}}]}"#,
        ),
        at(
            offsets[2],
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_2","type":"function","function":{"name":"get_weather","arguments":"{\"town\":1}"}}]},"finish_reason":"tool_calls"}]}"#,
        ),
        at(
            offsets[3],
            r#"{"choices":[],"usage":{"prompt_tokens":40,"completion_tokens":18}}"#,
        ),
        at(offsets[3], "[DONE]"),
    ]
}

fn tool_request_body() -> serde_json::Value {
    json!({
        "model": "test-model",
        "stream": true,
        "tools": [{
            "type": "function",
            "function": {
                "name": "get_weather",
                "parameters": {
                    "type": "object",
                    "required": ["city"],
                    "properties": {"city": {"type": "string"}}
                }
            }
        }]
    })
}

// ---------------------------------------------------------------------------------------------
// Assertion helpers
// ---------------------------------------------------------------------------------------------

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

#[track_caller]
fn assert_close(label: &str, measured: Duration, scheduled_ms: f64, tol_ms: f64) {
    let got = ms(measured);
    assert!(
        (got - scheduled_ms).abs() <= tol_ms,
        "{label}: measured {got:.3} ms, scheduled {scheduled_ms:.3} ms (tolerance ±{tol_ms} ms)"
    );
}

#[track_caller]
fn assert_close_ms(label: &str, got_ms: f64, scheduled_ms: f64, tol_ms: f64) {
    assert!(
        (got_ms - scheduled_ms).abs() <= tol_ms,
        "{label}: measured {got_ms:.3} ms, scheduled {scheduled_ms:.3} ms (tolerance ±{tol_ms} ms)"
    );
}

/// Expected gaps between consecutive scheduled offsets.
fn gaps(offsets: &[u64]) -> Vec<f64> {
    offsets.windows(2).map(|w| (w[1] - w[0]) as f64).collect()
}

/// Check TTFT, every ITL gap, TPOT and e2e of one outcome against a schedule.
#[track_caller]
fn assert_timings(
    label: &str,
    o: &LlmCallOutcome,
    deltas: &[u64],
    end: u64,
    completion: u64,
    tol: f64,
) {
    let t = o.timings();
    assert_close(
        &format!("{label} ttft"),
        t.ttft.expect("ttft"),
        deltas[0] as f64,
        tol,
    );
    let expected_itl = gaps(deltas);
    assert_eq!(
        t.itl.len(),
        expected_itl.len(),
        "{label} itl count {:?}",
        t.itl
    );
    for (i, (got, want)) in t.itl.iter().zip(&expected_itl).enumerate() {
        assert_close(&format!("{label} itl[{i}]"), *got, *want, tol);
    }
    assert_close(
        &format!("{label} e2e"),
        t.e2e.expect("e2e"),
        end as f64,
        tol,
    );
    let tpot_ms = (end - deltas[0]) as f64 / (completion - 1) as f64;
    assert_close(
        &format!("{label} tpot"),
        t.tpot.expect("tpot"),
        tpot_ms,
        tol,
    );
}

// ---------------------------------------------------------------------------------------------
// Simulated clock (tokio::time::pause): ±2 ms
// ---------------------------------------------------------------------------------------------

fn sim_now() -> std::time::Instant {
    tokio::time::Instant::now().into_std()
}

/// Drive one request over an in-memory pipe under the paused clock, framing the response
/// exactly like `run_sse_stream_observed` does (arrival taken right after `poll_frame()`).
async fn simulated_call(
    mock: &Arc<MockLlm>,
    path: &str,
    spec: &LlmStreamSpec,
    body: &serde_json::Value,
) -> LlmCallOutcome {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve_conn(server_io, Arc::clone(mock)));
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TestHyperIo(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body = Bytes::from(serde_json::to_vec(body).unwrap());
    let mut obs = LlmObserver::new(spec);
    obs.set_request_body(&body);
    let req = Request::post(path)
        .header("host", "mock.invalid")
        .header("content-type", "application/json")
        .header("accept", "text/event-stream")
        .body(Full::new(body))
        .unwrap();
    let request_start = sim_now();
    let resp = sender.send_request(req).await.unwrap();
    let (parts, mut incoming) = resp.into_parts();
    obs.on_headers(parts.status, &parts.headers, request_start);

    let mut framer = SseFramer::new();
    loop {
        let polled = poll_fn(|cx| Pin::new(&mut incoming).poll_frame(cx)).await;
        let arrival = sim_now();
        match polled {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    for ev in framer.push_chunk(data, arrival) {
                        obs.on_event(&ev);
                    }
                }
            }
            Some(Err(e)) => panic!("simulated stream failed: {e}"),
            None => {
                if let Some(ev) = framer.finish(arrival) {
                    obs.on_event(&ev);
                }
                break;
            }
        }
    }
    obs.on_stream_end(sim_now());
    obs.into_outcome(spec.profile, StreamEnd::Completed)
}

fn chat_body() -> serde_json::Value {
    json!({"model":"test-model","stream":true,"messages":[{"role":"user","content":"hi"}]})
}

#[tokio::test(start_paused = true)]
async fn simulated_openai_chat_ttft_itl_tpot_match_schedule_within_2ms() {
    let deltas = [120, 135, 160, 200, 260, 261];
    let (end, completion) = (300, 9);
    let mock = MockLlm::new([(
        "/v1/chat/completions",
        Reply::Stream(openai_chat_script(&deltas, end, completion)),
    )]);
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let t0 = tokio::time::Instant::now();
    let o = simulated_call(&mock, "/v1/chat/completions", &spec, &chat_body()).await;

    // Virtual time advanced by exactly the server's schedule.
    assert_eq!(t0.elapsed(), Duration::from_millis(end));
    assert_eq!(o.status, Some(200));
    assert_eq!(o.content, "Hello world! :)");
    assert_eq!(o.finish_reason.as_deref(), Some("stop"));
    assert_eq!(o.output_tokens(), (completion, TokenSource::Server));
    assert_timings(
        "openai_chat",
        &o,
        &deltas,
        end,
        completion,
        SIM_TOLERANCE_MS,
    );
    // A 1 ms gap is preserved; nothing is smeared by the measurement path.
    let itl = o.timings().itl;
    assert_close("itl[4] (1 ms gap)", itl[4], 1.0, SIM_TOLERANCE_MS);

    // The same outcome folded into the run-level telemetry histograms stays within ±2 ms.
    let stats = LlmRunStats::default();
    stats.record(&o);
    let s = stats.summary();
    assert_eq!((s.ttft.samples, s.itl.samples, s.tpot.samples), (1, 5, 1));
    assert_close_ms("summary ttft p50", s.ttft.p50_ms, 120.0, SIM_TOLERANCE_MS);
    assert_close_ms("summary itl max", s.itl.max_ms, 60.0, SIM_TOLERANCE_MS);
    assert_close_ms("summary itl min", s.itl.min_ms, 1.0, SIM_TOLERANCE_MS);
    assert_close_ms("summary tpot p50", s.tpot.p50_ms, 22.5, SIM_TOLERANCE_MS);
    assert_close_ms("summary e2e p50", s.e2e.p50_ms, 300.0, SIM_TOLERANCE_MS);
    assert_eq!(
        (s.input_tokens, s.output_tokens, s.cached_tokens),
        (12, 9, 4)
    );
    // 9 output tokens over the 0.3 s activity window.
    assert!((s.output_tokens_per_sec - 30.0).abs() < 1e-6, "{s:?}");
}

#[tokio::test(start_paused = true)]
async fn simulated_every_provider_profile_meets_2ms_tolerance() {
    let custom = custom_paths();
    let cases: Vec<(LlmProfile, Option<&LlmCustomPaths>, Vec<Sched>)> = vec![
        (
            LlmProfile::OpenaiChat,
            None,
            openai_chat_script(&SIM_DELTAS, SIM_END, SIM_COMPLETION),
        ),
        (LlmProfile::OpenaiResponses, None, openai_responses_script()),
        (LlmProfile::AnthropicMessages, None, anthropic_script()),
        (LlmProfile::GeminiSse, None, gemini_script()),
        (LlmProfile::CustomSse, Some(&custom), custom_script()),
    ];
    for (profile, paths, script) in cases {
        let label = format!("{profile:?}");
        let mock = MockLlm::new([("/stream", Reply::Stream(script))]);
        let spec = LlmStreamSpec::new(profile, paths).unwrap();
        let o = simulated_call(&mock, "/stream", &spec, &chat_body()).await;
        assert_eq!(o.status, Some(200), "{label}");
        assert_eq!(o.malformed_events, 0, "{label}");
        assert_eq!(o.content, "Hello world", "{label}");
        assert_eq!(o.finish_reason.as_deref(), Some("stop"), "{label}");
        assert_eq!(
            o.output_tokens(),
            (SIM_COMPLETION, TokenSource::Server),
            "{label}"
        );
        assert_eq!(o.input_tokens(), (12, TokenSource::Server), "{label}");
        assert_timings(
            &label,
            &o,
            &SIM_DELTAS,
            SIM_END,
            SIM_COMPLETION,
            SIM_TOLERANCE_MS,
        );
    }
}

#[tokio::test(start_paused = true)]
async fn simulated_tool_call_stream_has_itl_but_no_ttft_or_tpot() {
    let offsets = [40, 75, 115, 125];
    let mock = MockLlm::new([("/tools", Reply::Stream(openai_tool_script(offsets)))]);
    let body = tool_request_body();
    let tools = ToolSchemaSet::from_request_tools(&body).expect("tool schemas");
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None)
        .unwrap()
        .with_tools(tools);
    let o = simulated_call(&mock, "/tools", &spec, &body).await;
    assert_eq!(o.finish_reason.as_deref(), Some("tool_calls"));
    assert_eq!(o.tool_calls.len(), 2);
    assert_eq!(o.tool_calls[0].arguments, r#"{"city":"Oslo"}"#);
    assert_eq!(o.tool_calls_valid, 1, "{:?}", o.tool_calls);
    let t = o.timings();
    assert_eq!(t.ttft, None, "tool-call deltas do not count as first token");
    assert_eq!(t.tpot, None);
    assert_eq!(t.itl.len(), 2);
    assert_close("tool itl[0]", t.itl[0], 35.0, SIM_TOLERANCE_MS);
    assert_close("tool itl[1]", t.itl[1], 40.0, SIM_TOLERANCE_MS);
    assert_close("tool e2e", t.e2e.unwrap(), 125.0, SIM_TOLERANCE_MS);
}

#[tokio::test(start_paused = true)]
async fn simulated_429_retry_after_is_honoured_and_capped_at_2s() {
    let fast = openai_chat_script(&[10, 20, 30], 40, 3);
    let mock = MockLlm::new([
        (
            "/limited-1s",
            Reply::RateLimitFirst {
                n: 1,
                retry_after: "1",
                then: fast.clone(),
            },
        ),
        (
            "/limited-30s",
            Reply::RateLimitFirst {
                n: 1,
                retry_after: "30",
                then: fast,
            },
        ),
    ]);
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let policy = RetryPolicy::new(vec![429], 2, BackoffStrategy::Exponential);

    for (path, wait_ms) in [("/limited-1s", 1_000u64), ("/limited-30s", 2_000)] {
        let outcomes = Mutex::new(Vec::new());
        let (mock_ref, spec_ref, outcomes_ref) = (&mock, &spec, &outcomes);
        let t0 = tokio::time::Instant::now();
        let res = execute_with_retry(Some(&policy), move |_| async move {
            let o = simulated_call(mock_ref, path, spec_ref, &chat_body()).await;
            let attempt = AttemptOutcome {
                status: o.status,
                retry_after: o.retry_after,
                transport_error: false,
            };
            outcomes_ref.lock().unwrap().push(o);
            (attempt.status, attempt)
        })
        .await;
        let elapsed = t0.elapsed();
        let outcomes = outcomes.into_inner().unwrap();

        assert_eq!((res.http_reqs_total, res.retries_total), (2, 1), "{path}");
        assert_eq!(res.final_output, Some(200), "{path}");
        assert_eq!(res.http_req_failed, 0, "{path}");
        let limited = &outcomes[0];
        assert!(limited.rate_limited && limited.is_unbilled(), "{path}");
        assert_eq!(limited.billable_input_tokens(), 0);
        assert!(limited.usage.is_none() && limited.arrivals.is_empty());
        assert_eq!(limited.output_tokens().0, 0);
        assert!(!outcomes[1].rate_limited && !outcomes[1].is_unbilled());
        // Backoff = Retry-After capped at DEFAULT_MAX_BACKOFF (2 s), then a 40 ms stream.
        assert_close(path, elapsed, (wait_ms + 40) as f64, SIM_TOLERANCE_MS);
        let hits = mock.hits(path);
        assert_eq!(hits.len(), 2);
        assert_close(
            &format!("{path} server-side retry gap"),
            hits[1] - hits[0],
            wait_ms as f64,
            SIM_TOLERANCE_MS,
        );
    }
    // The raw Retry-After stays on the outcome; only the retry backoff is capped.
    let always = MockLlm::new([("/always", Reply::RateLimited { retry_after: "30" })]);
    let o = simulated_call(&always, "/always", &spec, &chat_body()).await;
    assert_eq!(o.retry_after, Some(Duration::from_secs(30)));
}

// ---------------------------------------------------------------------------------------------
// Live loopback (real clock, real TCP): <= 25 ms
// ---------------------------------------------------------------------------------------------

fn live_connector() -> ProtocolConnector {
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&Default::default());
    ProtocolConnector::new(
        dns,
        &policy,
        TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(10),
            graceful_stop: Duration::from_millis(500),
        },
        &TlsOptions::default(),
    )
    .unwrap()
}

fn live_sse_cfg(addr: SocketAddr, path: &str, body: &serde_json::Value) -> SseConfig {
    let mut cfg = SseConfig::new(format!("http://{addr}{path}").parse().unwrap());
    cfg.method = http::Method::POST;
    cfg.headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    cfg.body = Some(Bytes::from(serde_json::to_vec(body).unwrap()));
    cfg.collect_events = false;
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_openai_chat_ttft_itl_tpot_within_25ms_through_choke_point() {
    let deltas = [80, 110, 150, 175, 215];
    let (end, completion) = (240, 6);
    let mock = MockLlm::new([(
        "/v1/chat/completions",
        Reply::Stream(openai_chat_script(&deltas, end, completion)),
    )]);
    let addr = spawn_live_server(Arc::clone(&mock)).await;
    let connector = live_connector();
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let cfg = live_sse_cfg(addr, "/v1/chat/completions", &chat_body());
    let stats = LlmRunStats::default();

    let call = run_llm_call(&connector, &cfg, 0, &spec, &stats).await;
    let summary = call.stream.expect("stream ok");
    assert_eq!(summary.status, StatusCode::OK);
    let o = call.outcome;
    assert!(o.headers_received && !o.rate_limited && !o.aborted && !o.timed_out);
    assert_eq!(o.content, "Hello world!");
    assert_eq!(o.finish_reason.as_deref(), Some("stop"));
    assert_eq!(o.output_tokens(), (completion, TokenSource::Server));
    assert_timings(
        "live openai_chat",
        &o,
        &deltas,
        end,
        completion,
        LIVE_TOLERANCE_MS,
    );

    // The sink saw the same call: run-level histograms and usage totals.
    let s = stats.summary();
    assert_eq!((s.calls, s.rate_limited), (1, 0));
    assert_eq!((s.ttft.samples, s.itl.samples, s.tpot.samples), (1, 4, 1));
    assert_close_ms("live summary ttft", s.ttft.p50_ms, 80.0, LIVE_TOLERANCE_MS);
    assert_close_ms("live summary e2e", s.e2e.p50_ms, 240.0, LIVE_TOLERANCE_MS);
    assert_eq!(
        (s.input_tokens, s.output_tokens, s.cached_tokens),
        (12, 6, 4)
    );
    assert_eq!(mock.hits("/v1/chat/completions").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_anthropic_usage_and_timings_within_25ms() {
    let deltas: Vec<u64> = SIM_DELTAS.iter().map(|d| d + 20).collect();
    // Same shape as the simulated script, shifted by 20 ms so TTFT is clearly above loopback RTT.
    let script: Vec<Sched> = anthropic_script()
        .into_iter()
        .map(|mut f| {
            f.at_ms += 20;
            f
        })
        .collect();
    let mock = MockLlm::new([("/v1/messages", Reply::Stream(script))]);
    let addr = spawn_live_server(mock).await;
    let spec = LlmStreamSpec::new(LlmProfile::AnthropicMessages, None).unwrap();
    let cfg = live_sse_cfg(addr, "/v1/messages", &chat_body());
    let call = run_llm_call(&live_connector(), &cfg, 0, &spec, &NoopLlmSink).await;
    assert!(call.stream.is_ok());
    let o = call.outcome;
    let usage = o.usage.expect("usage");
    assert_eq!(
        (usage.prompt_tokens, usage.completion_tokens),
        (Some(12), Some(SIM_COMPLETION))
    );
    assert_eq!(o.finish_reason.as_deref(), Some("stop"));
    assert_timings(
        "live anthropic",
        &o,
        &deltas,
        SIM_END + 20,
        SIM_COMPLETION,
        LIVE_TOLERANCE_MS,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_tool_calls_are_assembled_validated_and_timed_within_25ms() {
    let offsets = [60, 95, 140, 150];
    let mock = MockLlm::new([("/tools", Reply::Stream(openai_tool_script(offsets)))]);
    let addr = spawn_live_server(mock).await;
    let body = tool_request_body();
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None)
        .unwrap()
        .with_tools(ToolSchemaSet::from_request_tools(&body).unwrap());
    let stats = LlmRunStats::default();
    let call = run_llm_call(
        &live_connector(),
        &live_sse_cfg(addr, "/tools", &body),
        0,
        &spec,
        &stats,
    )
    .await;
    assert!(call.stream.is_ok());
    let o = call.outcome;
    assert_eq!(o.tool_calls.len(), 2);
    assert_eq!(o.tool_calls[0].name, "get_weather");
    assert_eq!(o.tool_calls_valid, 1);
    assert_eq!(o.finish_reason.as_deref(), Some("tool_calls"));
    assert_eq!(o.output_tokens(), (18, TokenSource::Server));
    let t = o.timings();
    assert_eq!((t.ttft, t.tpot), (None, None));
    assert_eq!(t.itl.len(), 2);
    assert_close("live tool itl[0]", t.itl[0], 35.0, LIVE_TOLERANCE_MS);
    assert_close("live tool itl[1]", t.itl[1], 45.0, LIVE_TOLERANCE_MS);
    assert_close("live tool e2e", t.e2e.unwrap(), 150.0, LIVE_TOLERANCE_MS);
    let s = stats.summary();
    assert_eq!((s.tool_calls_total, s.tool_calls_valid), (2, 1));
    assert_eq!(s.tool_call_valid_rate(), Some(0.5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_429_is_rate_limited_unbilled_and_carries_retry_after() {
    let mock = MockLlm::new([("/limited", Reply::RateLimited { retry_after: "7" })]);
    let addr = spawn_live_server(mock).await;
    let mut spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    // Priced call under an active cap: the cost ledger (#120) must settle the 429 at $0.
    spec.set_cost_rule(LlmCostRule {
        model: Some("m".into()),
        pricing: ModelPricing {
            input_per_1m: 1_000_000_000,
            output_per_1m: 2_000_000_000,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
        loopback: false,
        fallback_max_tokens: 16,
    });
    let stats = LlmRunStats::default();
    let ledger = CostLedger::new(Some(1_000_000_000));
    let on_exhausted = || {};
    let sink = BudgetedSink {
        inner: &stats,
        ledger: &ledger,
        on_exhausted: &on_exhausted,
    };
    let call = run_llm_call(
        &live_connector(),
        &live_sse_cfg(addr, "/limited", &chat_body()),
        0,
        &spec,
        &sink,
    )
    .await;
    let summary = call
        .stream
        .expect("a 429 is a response, not a transport error");
    assert_eq!(summary.status, StatusCode::TOO_MANY_REQUESTS);
    let o = call.outcome;
    assert_eq!(o.status, Some(429));
    assert!(o.headers_received && o.rate_limited && !o.aborted && !o.timed_out);
    assert_eq!(o.retry_after, Some(Duration::from_secs(7)));
    // The JSON error body is never decoded as tokens: nothing billable (D6: $0).
    assert!(o.is_unbilled());
    assert!(o.usage.is_none() && o.arrivals.is_empty() && o.tool_calls.is_empty());
    assert_eq!((o.emitted_chars, o.output_tokens().0), (0, 0));
    assert!(o.estimated_input_tokens > 0, "request body was estimated");
    assert_eq!(o.billable_input_tokens(), 0);
    assert_eq!(
        o.cost_nano_usd, 0,
        "a 429 settles at $0 in the nano-USD ledger"
    );
    let cost = ledger.snapshot();
    assert_eq!(cost.estimated_cost_nano_usd, 0);
    assert_eq!(
        cost.reserved_nano_usd, 0,
        "the reservation was fully refunded"
    );
    assert_eq!(cost.calls_settled, 1);
    assert!(!cost.budget_exhausted);

    let s = stats.summary();
    assert_eq!((s.calls, s.rate_limited), (1, 1));
    assert_eq!((s.input_tokens, s.output_tokens), (0, 0));
    assert_eq!(
        s.ttft.samples + s.itl.samples + s.tpot.samples + s.e2e.samples,
        0
    );
}

// ---------------------------------------------------------------------------------------------
// Live loopback through the full runner: `retry_on` gating for 429 (D6)
// ---------------------------------------------------------------------------------------------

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
            graceful_stop: Duration::from_secs(2),
        },
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    ScenarioRunner::new(spec, eff, Some(ssrf), Redactor::new(), transport, dns, 16)
        .await
        .unwrap()
}

fn llm_run_yaml(addr: SocketAddr, path: &str, duration: &str, retry_on: &str) -> String {
    format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "{duration}"
scenarios:
  - name: "chat"
{retry_on}    steps:
      - name: "ask"
        sse:
          path: "{path}"
          json:
            model: "test-model"
            stream: true
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_retries_429_only_when_retry_on_lists_it_and_honours_retry_after() {
    let fast = openai_chat_script(&[5, 10, 15], 20, 3);
    let mock = MockLlm::new([(
        "/flaky",
        Reply::RateLimitFirst {
            n: 1,
            retry_after: "1",
            then: fast,
        },
    )]);
    let addr = spawn_live_server(Arc::clone(&mock)).await;
    let retry_on =
        "    retry_on:\n      statuses: [429]\n      max_retries: 1\n      backoff: \"fixed\"\n";
    let runner = build_runner(&llm_run_yaml(addr, "/flaky", "1500ms", retry_on)).await;
    let detailed = runner.run_with_details(false).await.unwrap();
    let summary = &detailed.summary;
    let llm = summary.llm.as_ref().expect("summary.llm");

    // Exactly one 429 (the first request), retried once after Retry-After: 1 s.
    assert_eq!(llm.rate_limited, 1, "{llm:?}");
    assert_eq!(summary.retries_total, 1);
    assert_eq!(summary.http_req_failed, 0, "the retried attempt succeeded");
    // Every counted attempt went through the choke point. A call still in flight when the
    // phase ends is dropped by the stop signal: the choke point records it as `cancelled`, the
    // runner does not count it in `http_reqs_total`.
    assert_eq!(
        llm.calls - llm.cancelled,
        summary.http_reqs_total,
        "{llm:?}"
    );
    let hits = mock.hits("/flaky");
    assert!(hits.len() >= 2, "{} hits", hits.len());
    let gap = hits[1] - hits[0];
    assert!(
        gap >= Duration::from_millis(1_000) && ms(gap) <= 1_000.0 + 250.0,
        "retry gap {gap:?} should honour Retry-After: 1"
    );
    // Every completed (non-429) stream was measured; the 429 added no latency sample.
    let completed_ok = summary.http_reqs_total - 1;
    assert!(completed_ok >= 1);
    assert!(llm.ttft.samples >= completed_ok && llm.ttft.samples < llm.calls);
    assert!(llm.finish_reasons.get("stop").copied().unwrap_or(0) >= completed_ok);
    assert!(llm.output_tokens >= 3 * completed_ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_does_not_retry_429_without_429_in_retry_on() {
    for retry_on in [
        "",
        "    retry_on:\n      statuses: [502, 503]\n      max_retries: 2\n      backoff: \"fixed\"\n",
    ] {
        let mock = MockLlm::new([("/limited", Reply::RateLimited { retry_after: "0" })]);
        let addr = spawn_live_server(Arc::clone(&mock)).await;
        let runner = build_runner(&llm_run_yaml(addr, "/limited", "100ms", retry_on)).await;
        let detailed = runner.run_with_details(false).await.unwrap();
        let summary = &detailed.summary;
        let llm = summary.llm.as_ref().expect("summary.llm");
        assert!(llm.calls >= 1);
        assert_eq!(summary.retries_total, 0, "retry_on={retry_on:?}");
        // Calls dropped in flight at phase end are `cancelled` and not in `http_reqs_total`.
        assert_eq!(llm.calls - llm.cancelled, summary.http_reqs_total);
        assert!(llm.rate_limited >= summary.http_reqs_total && llm.rate_limited <= llm.calls);
        assert_eq!(summary.http_req_failed, summary.http_reqs_total);
        let hits = mock.hits("/limited").len() as u64;
        assert!(hits >= summary.http_reqs_total && hits <= llm.calls);
        // $0: rate-limited calls add no input/output tokens and no latency samples.
        assert_eq!((llm.input_tokens, llm.output_tokens), (0, 0));
        assert_eq!(llm.ttft.samples + llm.e2e.samples, 0);
    }
}

/// Review round 1, finding 4: a step priced as loopback (`$0`, exempt from the MCP
/// `allow_external_llm` guardrail) must never dial a non-loopback host, whatever the rendered
/// URI (case-variant scheme, templated path, Rhai `before_request` rewrite) turns into.
#[tokio::test]
async fn loopback_priced_call_refuses_non_loopback_rendered_uri() {
    let mut spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    spec.set_cost_rule(LlmCostRule {
        model: Some("m".into()),
        pricing: ModelPricing::FREE,
        loopback: true,
        fallback_max_tokens: 16,
    });
    let stats = LlmRunStats::default();
    // Unroutable documentation address: the call must be refused before any dial.
    let cfg = SseConfig::new("https://203.0.113.7/v1/chat/completions".parse().unwrap());
    let call = run_llm_call(&live_connector(), &cfg, 0, &spec, &stats).await;
    // Review round 2, finding 1: a policy refusal, not a cost-cap refusal.
    assert!(call.outcome.policy_refused);
    assert!(!call.outcome.budget_refused);
    let err = call.stream.unwrap_err().to_string();
    assert!(err.contains("203.0.113.7"), "{err}");
    assert!(err.contains("refusing to dial"), "{err}");
    let t = stats.snapshot();
    assert_eq!((t.calls, t.budget_refused, t.policy_refused), (0, 0, 1));
}

/// Review round 2, finding 7: an LLM server that streams one oversized (> 1 MiB) `data:` line
/// fails the call (aborted after headers) instead of buffering without bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_oversized_sse_event_aborts_the_llm_call() {
    let huge = "x".repeat(loadbench_core::protocols::llm::MAX_LLM_SSE_EVENT_BYTES + 1024);
    let mock = MockLlm::new([("/v1/chat/completions", Reply::Stream(vec![at(5, huge)]))]);
    let addr = spawn_live_server(Arc::clone(&mock)).await;
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let cfg = live_sse_cfg(addr, "/v1/chat/completions", &chat_body());
    let stats = LlmRunStats::default();
    let call = run_llm_call(&live_connector(), &cfg, 0, &spec, &stats).await;
    let err = call.stream.unwrap_err().to_string();
    assert!(err.contains("exceeds"), "{err}");
    assert!(call.outcome.headers_received && call.outcome.aborted);
    assert_eq!(call.outcome.events_decoded, 0);
    let t = stats.snapshot();
    assert_eq!((t.calls, t.aborted), (1, 1));
}
