//! Types and tool-executor interface for native `agentic_loop` execution.

use std::future::Future;
use std::pin::Pin;

use crate::protocols::llm_conversation::ConversationState;
use crate::protocols::{ProtocolError, SseStreamSummary};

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

/// Result of [`super::run_agentic_loop`].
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
