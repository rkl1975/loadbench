//! Run-wide agentic-loop counters, snapshot totals, and task timing accumulator.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::config::MAX_AGENTIC_TURNS;
pub use crate::metrics::agentic::{AgentTurnStats, AgenticSummary};
use crate::protocols::SseStreamSummary;

use super::types::{AgenticRun, AgenticTermination};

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

    pub(super) fn finish(&self, run: &AgenticRun) {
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
pub(super) struct TaskTiming {
    first_ttfe: Option<Option<std::time::Duration>>,
    events_total: u64,
    bytes_received: u64,
}

impl TaskTiming {
    pub(super) fn observe(&mut self, s: &SseStreamSummary) {
        if self.first_ttfe.is_none() {
            self.first_ttfe = Some(s.ttfe);
        }
        self.events_total += s.events_total;
        self.bytes_received += s.bytes_received;
    }

    pub(super) fn finish(&self, mut s: SseStreamSummary, started: Instant) -> SseStreamSummary {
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
