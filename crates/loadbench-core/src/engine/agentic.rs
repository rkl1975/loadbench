//! Native `agentic_loop` execution (M6 #117, `llm` feature).
//!
//! [`run_agentic_loop`] runs one agent task for one VU:
//!
//! 1. Seed a bounded [`ConversationState`] from the step's first rendered request body.
//! 2. Send the conversation through the single LLM choke point
//!    ([`run_llm_call`](super::llm_exec::run_llm_call)) — every turn is decoded, timestamped,
//!    and recorded in the run's LLM sink (telemetry / cost ledger) exactly like a single call.
//! 3. If the model finished with `finish_reason == "stop"`, the task completed. If it requested
//!    tool calls, execute at most `max_tool_calls_per_turn` of them through a
//!    [`ToolExecutor`], append the assistant turn and the (`<= 64 KiB`) results, bound the
//!    context to `max_context_tokens`, and send again — until `stop` or `max_turns` requests.
//!
//! Tool execution is pluggable: `sse.agentic_loop.tool_handlers` (mock / HTTP / gRPC, #118) are
//! dispatched by [`super::tool_dispatch::ToolDispatcher`] (#179 adds MCP). Steps without
//! `tool_handlers` use [`PlaceholderToolExecutor`], which answers every call immediately with a
//! deterministic JSON acknowledgement.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use super::llm_exec::{LlmOutcomeSink, run_llm_call};
use crate::config::MAX_AGENTIC_TURNS;
pub use crate::metrics::agentic::{AgentTurnStats, AgenticSummary};
use crate::protocols::llm::LlmStreamSpec;
use crate::protocols::llm_conversation::{
    ConversationLimits, ConversationState, assistant_tool_turn, truncate_on_char_boundary,
};
use crate::protocols::llm_request::LlmMessage;
use crate::protocols::{ProtocolConnector, ProtocolError, SseConfig, SseStreamSummary};

/// One tool call handed to a [`ToolExecutor`].
#[derive(Debug, Clone, Copy)]
pub struct ToolInvocation<'a> {
    /// 1-based turn that requested the call.
    pub turn: u32,
    pub call_id: &'a str,
    pub name: &'a str,
    /// JSON argument text (already capped at `max_tool_argument_bytes`).
    pub arguments: &'a str,
}

/// Result of one tool call. `content` is capped at `max_tool_result_bytes` by the loop before
/// it is appended to the conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    pub content: String,
    pub is_error: bool,
}

/// Boxed future returned by [`ToolExecutor::execute`].
pub type ToolFuture<'a> = Pin<Box<dyn Future<Output = ToolOutput> + Send + 'a>>;

/// Executes the tool calls requested by the model (extension point for #118 / #179).
pub trait ToolExecutor: Send + Sync {
    fn execute<'a>(&'a self, call: ToolInvocation<'a>) -> ToolFuture<'a>;
}

/// Default executor until `tool_handlers` exist: answers every call immediately with
/// `{"tool": <name>, "status": "ok"}` (deterministic, no I/O).
#[derive(Debug, Clone, Copy, Default)]
pub struct PlaceholderToolExecutor;

impl ToolExecutor for PlaceholderToolExecutor {
    fn execute<'a>(&'a self, call: ToolInvocation<'a>) -> ToolFuture<'a> {
        let content = serde_json::json!({ "tool": call.name, "status": "ok" }).to_string();
        Box::pin(async move {
            ToolOutput {
                content,
                is_error: false,
            }
        })
    }
}

/// Why an agent task ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgenticTermination {
    /// The model answered with `finish_reason == "stop"` (task success).
    Stop,
    /// `max_turns` requests were made and the last one still asked for tools.
    MaxTurns,
    /// The conversation could not be kept within `max_context_tokens` (before the first request,
    /// or after appending the newest exchange); no further request was sent.
    ContextExhausted,
    /// The model ended a turn without `stop` and without tool calls (e.g. `length`,
    /// `content_filter`, or no finish reason).
    Ended { finish_reason: Option<String> },
    /// A turn failed (transport error, timeout, non-2xx status, or an unusable first body).
    Failed,
    /// The cost ledger (#120) refused the next turn before dialing (cost cap reached). Nothing
    /// was sent for that turn; like a cancelled task, it is not counted as finished.
    BudgetRefused,
    /// Graceful or hard stop interrupted the task before starting the next turn or tool dispatch.
    /// Like [`Self::BudgetRefused`], it is not counted as a finished/failed task.
    Cancelled,
}

impl AgenticTermination {
    /// Stable snake_case label.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::MaxTurns => "max_turns",
            Self::ContextExhausted => "context_exhausted",
            Self::Ended { .. } => "ended",
            Self::Failed => "failed",
            Self::BudgetRefused => "budget_refused",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Result of [`run_agentic_loop`].
#[derive(Debug)]
pub struct AgenticRun {
    pub termination: AgenticTermination,
    /// LLM requests made (each went through the choke point).
    pub turns: u32,
    pub tool_calls_executed: u64,
    pub tool_calls_dropped: u64,
    /// Final conversation (`None` when the first body could not seed one).
    pub conversation: Option<ConversationState>,
    /// The step result: the last turn's stream summary with `stream_duration` covering the whole
    /// task (all turns + tool execution), `ttfe` from the first turn, and `events_total` /
    /// `bytes_received` summed over turns. `Err` when the last turn failed at the transport level
    /// or no request could be sent.
    pub stream: Result<SseStreamSummary, ProtocolError>,
}

/// Run-wide agentic-loop counters (one update per finished agent task).
#[derive(Debug)]
pub struct AgenticRunStats {
    pub tasks_started: AtomicU64,
    pub tasks_stopped: AtomicU64,
    pub tasks_max_turns: AtomicU64,
    pub tasks_context_exhausted: AtomicU64,
    pub tasks_ended: AtomicU64,
    pub tasks_failed: AtomicU64,
    pub turns: AtomicU64,
    pub tool_calls_executed: AtomicU64,
    /// Executed tool calls whose handler reported an error (`is_error`).
    pub tool_calls_failed: AtomicU64,
    pub tool_calls_dropped: AtomicU64,
    pub tool_arguments_truncated: AtomicU64,
    pub tool_results_truncated: AtomicU64,
    pub context_trims: AtomicU64,
    /// `turns_per_task[n]` = finished tasks that made exactly `n` LLM requests (exact, lock-free
    /// distribution behind the `agent_turns` report metric; `n <= MAX_AGENTIC_TURNS`).
    turns_per_task: Box<[AtomicU64]>,
}

impl Default for AgenticRunStats {
    fn default() -> Self {
        Self {
            tasks_started: AtomicU64::new(0),
            tasks_stopped: AtomicU64::new(0),
            tasks_max_turns: AtomicU64::new(0),
            tasks_context_exhausted: AtomicU64::new(0),
            tasks_ended: AtomicU64::new(0),
            tasks_failed: AtomicU64::new(0),
            turns: AtomicU64::new(0),
            tool_calls_executed: AtomicU64::new(0),
            tool_calls_failed: AtomicU64::new(0),
            tool_calls_dropped: AtomicU64::new(0),
            tool_arguments_truncated: AtomicU64::new(0),
            tool_results_truncated: AtomicU64::new(0),
            context_trims: AtomicU64::new(0),
            turns_per_task: (0..=MAX_AGENTIC_TURNS).map(|_| AtomicU64::new(0)).collect(),
        }
    }
}

/// Plain-value snapshot of [`AgenticRunStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgenticRunTotals {
    pub tasks_started: u64,
    pub tasks_stopped: u64,
    pub tasks_max_turns: u64,
    pub tasks_context_exhausted: u64,
    pub tasks_ended: u64,
    pub tasks_failed: u64,
    pub turns: u64,
    pub tool_calls_executed: u64,
    pub tool_calls_failed: u64,
    pub tool_calls_dropped: u64,
    pub tool_arguments_truncated: u64,
    pub tool_results_truncated: u64,
    pub context_trims: u64,
}

impl AgenticRunTotals {
    /// Tasks that reached a termination (started minus cancelled mid-task).
    #[must_use]
    pub const fn tasks_finished(&self) -> u64 {
        self.tasks_stopped
            + self.tasks_max_turns
            + self.tasks_context_exhausted
            + self.tasks_ended
            + self.tasks_failed
    }
}

impl AgenticRunStats {
    #[must_use]
    pub fn snapshot(&self) -> AgenticRunTotals {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        AgenticRunTotals {
            tasks_started: l(&self.tasks_started),
            tasks_stopped: l(&self.tasks_stopped),
            tasks_max_turns: l(&self.tasks_max_turns),
            tasks_context_exhausted: l(&self.tasks_context_exhausted),
            tasks_ended: l(&self.tasks_ended),
            tasks_failed: l(&self.tasks_failed),
            turns: l(&self.turns),
            tool_calls_executed: l(&self.tool_calls_executed),
            tool_calls_failed: l(&self.tool_calls_failed),
            tool_calls_dropped: l(&self.tool_calls_dropped),
            tool_arguments_truncated: l(&self.tool_arguments_truncated),
            tool_results_truncated: l(&self.tool_results_truncated),
            context_trims: l(&self.context_trims),
        }
    }

    /// Report-ready summary (`agent_turns`, `agent_task_success_rate`, ...); `None` when no
    /// agent task was started.
    #[must_use]
    pub fn summary(&self) -> Option<AgenticSummary> {
        let totals = self.snapshot();
        if totals.tasks_started == 0 {
            return None;
        }
        let histogram: Vec<u64> = self
            .turns_per_task
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .collect();
        Some(AgenticSummary {
            tasks_started: totals.tasks_started,
            tasks_finished: totals.tasks_finished(),
            tasks_succeeded: totals.tasks_stopped,
            tasks_max_turns: totals.tasks_max_turns,
            tasks_context_exhausted: totals.tasks_context_exhausted,
            tasks_ended: totals.tasks_ended,
            tasks_failed: totals.tasks_failed,
            turns_total: totals.turns,
            turns_per_task: AgentTurnStats::from_histogram(&histogram),
            tool_calls_executed: totals.tool_calls_executed,
            tool_calls_failed: totals.tool_calls_failed,
            tool_calls_dropped: totals.tool_calls_dropped,
            tool_arguments_truncated: totals.tool_arguments_truncated,
            tool_results_truncated: totals.tool_results_truncated,
            context_trims: totals.context_trims,
        })
    }

    fn finish(&self, run: &AgenticRun) {
        if matches!(
            run.termination,
            AgenticTermination::BudgetRefused | AgenticTermination::Cancelled
        ) {
            // Interrupted by the cost circuit breaker or graceful stop: not a finished task.
            return;
        }
        let idx = (run.turns as usize).min(self.turns_per_task.len() - 1);
        self.turns_per_task[idx].fetch_add(1, Ordering::Relaxed);
        let counter = match run.termination {
            AgenticTermination::Stop => &self.tasks_stopped,
            AgenticTermination::MaxTurns => &self.tasks_max_turns,
            AgenticTermination::ContextExhausted => &self.tasks_context_exhausted,
            AgenticTermination::Ended { .. } => &self.tasks_ended,
            AgenticTermination::Failed => &self.tasks_failed,
            AgenticTermination::BudgetRefused | AgenticTermination::Cancelled => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if let Some(c) = &run.conversation {
            self.context_trims
                .fetch_add(c.trimmed_exchanges(), Ordering::Relaxed);
        }
    }
}

/// Combines per-turn stream summaries into the step-level summary of the task.
#[derive(Default)]
struct TaskTiming {
    first_ttfe: Option<Option<std::time::Duration>>,
    events_total: u64,
    bytes_received: u64,
}

impl TaskTiming {
    fn observe(&mut self, s: &SseStreamSummary) {
        if self.first_ttfe.is_none() {
            self.first_ttfe = Some(s.ttfe);
        }
        self.events_total += s.events_total;
        self.bytes_received += s.bytes_received;
    }

    fn finish(&self, mut s: SseStreamSummary, started: Instant) -> SseStreamSummary {
        s.stream_duration = started.elapsed();
        if let Some(ttfe) = self.first_ttfe {
            s.ttfe = ttfe;
        }
        s.events_total = self.events_total;
        s.bytes_received = self.bytes_received;
        let secs = s.stream_duration.as_secs_f64();
        s.events_per_sec = if secs > 0.0 {
            self.events_total as f64 / secs
        } else {
            0.0
        };
        s
    }
}

/// Run one agent task (see the module docs). `sse_cfg.body` is the first request (rendered by
/// `sse.llm` or `sse.json`); every turn reuses `sse_cfg`'s URI, method and headers with the
/// conversation body. The future may be dropped at any point (run stop): the in-flight turn is
/// then recorded as cancelled by the choke point and the task is not counted as finished.
#[allow(clippy::too_many_arguments)]
pub async fn run_agentic_loop(
    connector: &ProtocolConnector,
    sse_cfg: &SseConfig,
    vu_id: u64,
    spec: &LlmStreamSpec,
    limits: &ConversationLimits,
    tools: &dyn ToolExecutor,
    sink: &dyn LlmOutcomeSink,
    stats: &AgenticRunStats,
) -> AgenticRun {
    stats.tasks_started.fetch_add(1, Ordering::Relaxed);
    let run = agentic_loop_inner(connector, sse_cfg, vu_id, spec, limits, tools, sink, stats).await;
    stats.finish(&run);
    run
}

#[allow(clippy::too_many_arguments)]
async fn agentic_loop_inner(
    connector: &ProtocolConnector,
    sse_cfg: &SseConfig,
    vu_id: u64,
    spec: &LlmStreamSpec,
    limits: &ConversationLimits,
    tools: &dyn ToolExecutor,
    sink: &dyn LlmOutcomeSink,
    stats: &AgenticRunStats,
) -> AgenticRun {
    let started = Instant::now();
    let mut run = AgenticRun {
        termination: AgenticTermination::Failed,
        turns: 0,
        tool_calls_executed: 0,
        tool_calls_dropped: 0,
        conversation: None,
        stream: Err(ProtocolError::Sse(
            "agentic_loop: no request was sent".to_string(),
        )),
    };
    let seeded = sse_cfg
        .body
        .as_deref()
        .ok_or(crate::protocols::llm_conversation::ConversationError::NotJsonObject)
        .and_then(|b| ConversationState::seed(spec.profile, *limits, b));
    let mut state = match seeded {
        Ok(s) => s,
        Err(e) => {
            run.stream = Err(ProtocolError::Sse(e.to_string()));
            return run;
        }
    };
    if !state.fits() {
        run.termination = AgenticTermination::ContextExhausted;
        run.stream = Err(ProtocolError::Sse(format!(
            "agentic_loop: the first request (~{} estimated prompt tokens) exceeds max_context_tokens {}",
            state.context_tokens(),
            limits.max_context_tokens
        )));
        run.conversation = Some(state);
        return run;
    }

    let mut timing = TaskTiming::default();
    let mut turn_cfg = sse_cfg.clone();
    for turn in 1..=limits.max_turns {
        if sink.stop_requested() {
            run.termination = AgenticTermination::Cancelled;
            run.stream = Err(ProtocolError::Http(
                "agentic turn skipped: graceful stop requested".into(),
            ));
            run.conversation = Some(state);
            return run;
        }
        if turn > 1 {
            turn_cfg.body = Some(state.request_body_bytes());
        }
        let call = run_llm_call(connector, &turn_cfg, vu_id, spec, sink).await;
        if call.outcome.budget_refused {
            run.termination = AgenticTermination::BudgetRefused;
            run.stream = call.stream;
            run.conversation = Some(state);
            return run;
        }
        if call.outcome.cancelled && sink.stop_requested() {
            run.termination = AgenticTermination::Cancelled;
            run.stream = call.stream;
            run.conversation = Some(state);
            return run;
        }
        if call.outcome.policy_refused {
            // Refused by a safety policy before dialing (nothing sent): the task failed.
            run.termination = AgenticTermination::Failed;
            run.stream = call.stream;
            run.conversation = Some(state);
            return run;
        }
        run.turns = turn;
        stats.turns.fetch_add(1, Ordering::Relaxed);
        let summary = match call.stream {
            Ok(s) => s,
            Err(e) => {
                run.termination = AgenticTermination::Failed;
                run.stream = Err(e);
                run.conversation = Some(state);
                return run;
            }
        };
        timing.observe(&summary);
        if !summary.status.is_success() {
            run.termination = AgenticTermination::Failed;
            run.stream = Ok(timing.finish(summary, started));
            run.conversation = Some(state);
            return run;
        }
        let outcome = call.outcome;
        let finish = outcome.finish_reason.as_deref();

        if finish == Some("stop") || outcome.tool_calls.is_empty() {
            if !outcome.content.is_empty() {
                // Final answer: kept in the history (bounded like any exchange) but never sent.
                state.push_exchange(vec![LlmMessage::Assistant(outcome.content)]);
            }
            run.termination = if finish == Some("stop") {
                AgenticTermination::Stop
            } else {
                AgenticTermination::Ended {
                    finish_reason: outcome.finish_reason,
                }
            };
            run.stream = Ok(timing.finish(summary, started));
            run.conversation = Some(state);
            return run;
        }

        if turn == limits.max_turns {
            run.termination = AgenticTermination::MaxTurns;
            run.stream = Ok(timing.finish(summary, started));
            run.conversation = Some(state);
            return run;
        }

        if sink.stop_requested() {
            run.termination = AgenticTermination::Cancelled;
            run.stream = Ok(timing.finish(summary, started));
            run.conversation = Some(state);
            return run;
        }

        let assistant = assistant_tool_turn(&outcome.content, &outcome.tool_calls, limits, turn);
        run.tool_calls_dropped += assistant.dropped_calls as u64;
        stats
            .tool_calls_dropped
            .fetch_add(assistant.dropped_calls as u64, Ordering::Relaxed);
        stats
            .tool_arguments_truncated
            .fetch_add(assistant.truncated_arguments as u64, Ordering::Relaxed);
        let mut exchange = Vec::with_capacity(assistant.calls().len() + 1);
        for c in assistant.calls() {
            if sink.stop_requested() {
                run.termination = AgenticTermination::Cancelled;
                run.stream = Ok(timing.finish(summary, started));
                run.conversation = Some(state);
                return run;
            }
            let mut out = tools
                .execute(ToolInvocation {
                    turn,
                    call_id: &c.id,
                    name: &c.name,
                    arguments: &c.arguments,
                })
                .await;
            // Scrub BEFORE truncating so secrets spanning `max_tool_result_bytes` cannot be
            // sliced into an unmatchable prefix before entering `ConversationState`.
            if let Some(redactor) = sink.redactor() {
                out.content = redactor.scrub_str(&out.content);
            }
            if truncate_on_char_boundary(&mut out.content, limits.max_tool_result_bytes) {
                stats.tool_results_truncated.fetch_add(1, Ordering::Relaxed);
            }
            run.tool_calls_executed += 1;
            stats.tool_calls_executed.fetch_add(1, Ordering::Relaxed);
            if out.is_error {
                stats.tool_calls_failed.fetch_add(1, Ordering::Relaxed);
            }
            exchange.push(LlmMessage::ToolResult {
                call_id: c.id.clone(),
                name: c.name.clone(),
                content: out.content,
                is_error: out.is_error,
            });
        }
        exchange.insert(0, assistant.message);
        if !state.push_exchange(exchange) {
            run.termination = AgenticTermination::ContextExhausted;
            run.stream = Ok(timing.finish(summary, started));
            run.conversation = Some(state);
            return run;
        }
    }
    // Unreachable for max_turns >= 1 (validated): the last turn always returns above.
    run.termination = AgenticTermination::MaxTurns;
    run.conversation = Some(state);
    run
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn placeholder_executor_is_deterministic_json() {
        let out = PlaceholderToolExecutor
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c",
                name: "get_weather",
                arguments: "{}",
            })
            .await;
        assert!(!out.is_error);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&out.content).unwrap(),
            serde_json::json!({ "tool": "get_weather", "status": "ok" })
        );
    }

    #[test]
    fn totals_count_finished_tasks() {
        let t = AgenticRunTotals {
            tasks_started: 6,
            tasks_stopped: 2,
            tasks_max_turns: 1,
            tasks_context_exhausted: 1,
            tasks_ended: 0,
            tasks_failed: 1,
            ..AgenticRunTotals::default()
        };
        assert_eq!(t.tasks_finished(), 5);
        assert_eq!(AgenticTermination::Stop.as_str(), "stop");
        assert_eq!(
            AgenticTermination::Ended {
                finish_reason: None
            }
            .as_str(),
            "ended"
        );
    }

    #[tokio::test]
    async fn agentic_loop_scrubs_tool_output_before_truncation_and_conversation() {
        use std::convert::Infallible;
        use std::pin::Pin;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll};

        use bytes::Bytes;
        use http::{Method, Response, StatusCode, Uri};
        use http_body_util::{BodyExt, Full};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use serde_json::{Value, json};
        use tokio::net::TcpListener;

        use crate::config::LlmProfile;
        use crate::protocols::llm::LlmCallOutcome;
        use crate::safety::{REDACTED, Redactor, SsrfPolicy};
        use crate::transport::{DnsMode, DnsResolver, TransportTimeouts};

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

        let captured: Arc<Mutex<Vec<Value>>> = Arc::default();
        let captured_srv = Arc::clone(&captured);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let captured_conn = Arc::clone(&captured_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let captured_req = Arc::clone(&captured_conn);
                        async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let value: Value = serde_json::from_slice(&body).unwrap();
                            let turn_idx = {
                                let mut guard = captured_req.lock().unwrap();
                                guard.push(value);
                                guard.len()
                            };
                            let sse = if turn_idx == 1 {
                                concat!(
                                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"fetch\",\"arguments\":\"{}\"}}]},\"finish_reason\":null}]}\n\n",
                                    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                                    "data: [DONE]\n\n"
                                )
                            } else {
                                concat!(
                                    "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":null}]}\n\n",
                                    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                                    "data: [DONE]\n\n"
                                )
                            };
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/event-stream")
                                    .body(Full::new(Bytes::from(sse)))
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

        let secret = "sk_boundary_secret_1234567890";
        let secret_prefix = &secret[..14];
        // 44-byte prefix + 29-byte secret crosses the 64-byte `max_tool_result_bytes` cap.
        // Scrubbing BEFORE truncation ensures the secret is redacted as a whole before slicing.
        struct SecretToolExecutor(String);
        impl ToolExecutor for SecretToolExecutor {
            fn execute<'a>(&'a self, _call: ToolInvocation<'a>) -> ToolFuture<'a> {
                let payload = format!("prefix_pad_0123456789_0123456789_0123456789_{}", self.0);
                Box::pin(async move {
                    ToolOutput {
                        content: payload,
                        is_error: false,
                    }
                })
            }
        }

        struct RedactingSink {
            redactor: Redactor,
        }
        impl LlmOutcomeSink for RedactingSink {
            fn record(&self, _outcome: &LlmCallOutcome) {}
            fn redactor(&self) -> Option<&Redactor> {
                Some(&self.redactor)
            }
        }

        let redactor = Redactor::new();
        redactor.add_global_secret(secret);
        let sink = RedactingSink { redactor };

        let ssrf = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..Default::default()
        };
        let connector = ProtocolConnector::with_ssrf_policy(
            Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
            ssrf,
            TransportTimeouts::default(),
            &crate::transport::TlsOptions::default(),
        )
        .unwrap();

        let uri: Uri = format!("http://{addr}/v1/chat/completions")
            .parse()
            .unwrap();
        let mut sse_cfg = SseConfig::new(uri);
        sse_cfg.method = Method::POST;
        sse_cfg.body = Some(Bytes::from(
            json!({
                "model": "test-model",
                "stream": true,
                "messages": [{ "role": "user", "content": "hi" }]
            })
            .to_string(),
        ));

        let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
        let limits = ConversationLimits {
            max_turns: 4,
            max_context_tokens: 4096,
            max_tool_calls_per_turn: 4,
            max_tool_argument_bytes: 1024,
            max_tool_result_bytes: 64,
        };
        let stats = AgenticRunStats::default();
        let tools = SecretToolExecutor(secret.to_string());

        let run = run_agentic_loop(
            &connector, &sse_cfg, 1, &spec, &limits, &tools, &sink, &stats,
        )
        .await;

        assert_eq!(run.termination, AgenticTermination::Stop);
        assert_eq!(run.turns, 2);

        let conv = run.conversation.expect("conversation preserved");
        let conv_json = conv.request_body().to_string();
        assert!(!conv_json.contains(secret));
        assert!(!conv_json.contains(secret_prefix));
        assert!(conv_json.contains(REDACTED));

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        let turn2_body = reqs[1].to_string();
        assert!(!turn2_body.contains(secret));
        assert!(!turn2_body.contains(secret_prefix));
        assert!(turn2_body.contains(REDACTED));
    }
}
