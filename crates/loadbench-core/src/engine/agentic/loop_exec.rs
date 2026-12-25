//! Multi-turn agentic loop execution over the single LLM choke point.

use std::sync::atomic::Ordering;
use std::time::Instant;

use super::super::llm_exec::{LlmOutcomeSink, run_llm_call};
use super::stats::{AgenticRunStats, TaskTiming};
use super::types::{AgenticRun, AgenticTermination, ToolExecutor, ToolInvocation};
use crate::protocols::llm::LlmStreamSpec;
use crate::protocols::llm_conversation::{
    ConversationLimits, ConversationState, assistant_tool_turn,
};
use crate::protocols::llm_request::LlmMessage;
use crate::protocols::{ProtocolConnector, ProtocolError, SseConfig};
use crate::util::text::truncate_string_in_place;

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
            if truncate_string_in_place(&mut out.content, limits.max_tool_result_bytes) {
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
