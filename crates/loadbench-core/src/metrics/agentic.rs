//! Run-level `agentic_loop` summary (M6 #118): `agent_turns` and `agent_task_success_rate`.
//!
//! Not feature-gated so reports and the CLI can name these metrics in every build; only runs with
//! the `llm` feature ever fill [`AgenticSummary`].

use serde::{Deserialize, Serialize};

/// `RunReport.summary.metrics` key: distribution of LLM requests (turns) per finished agent task.
pub const AGENT_TURNS_METRIC: &str = "agent_turns";
/// `RunReport.summary.metrics` key: `tasks_succeeded / tasks_finished`.
pub const AGENT_TASK_SUCCESS_RATE_METRIC: &str = "agent_task_success_rate";

/// Distribution of turns per finished agent task (exact; turns are bounded by `max_turns`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentTurnStats {
    /// Finished tasks.
    pub samples: u64,
    pub min: f64,
    pub mean: f64,
    pub p50: f64,
    pub p90: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

impl AgentTurnStats {
    /// Build from `histogram[n]` = tasks that made exactly `n` requests. Quantiles use the
    /// nearest-rank method.
    #[must_use]
    pub fn from_histogram(histogram: &[u64]) -> Self {
        let samples: u64 = histogram.iter().sum();
        if samples == 0 {
            return Self::default();
        }
        let weighted: u128 = histogram
            .iter()
            .enumerate()
            .map(|(n, c)| n as u128 * u128::from(*c))
            .sum();
        let quantile = |q: f64| -> f64 {
            let rank = ((q * samples as f64).ceil() as u64).clamp(1, samples);
            let mut seen = 0u64;
            for (n, c) in histogram.iter().enumerate() {
                seen += c;
                if seen >= rank {
                    return n as f64;
                }
            }
            0.0
        };
        let first = histogram.iter().position(|c| *c > 0).unwrap_or(0);
        let last = histogram.iter().rposition(|c| *c > 0).unwrap_or(0);
        Self {
            samples,
            min: first as f64,
            mean: weighted as f64 / samples as f64,
            p50: quantile(0.50),
            p90: quantile(0.90),
            p95: quantile(0.95),
            p99: quantile(0.99),
            max: last as f64,
        }
    }
}

/// Aggregate of every `agentic_loop` agent task of a run (`RunSummary.agentic`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgenticSummary {
    pub tasks_started: u64,
    /// Tasks that reached a termination (cancelled tasks are not finished).
    pub tasks_finished: u64,
    /// Tasks that ended with `finish_reason == "stop"`.
    pub tasks_succeeded: u64,
    pub tasks_max_turns: u64,
    pub tasks_context_exhausted: u64,
    pub tasks_ended: u64,
    pub tasks_failed: u64,
    /// LLM requests made by agent tasks (every one went through the LLM choke point).
    pub turns_total: u64,
    /// Turns per finished task.
    pub turns_per_task: AgentTurnStats,
    pub tool_calls_executed: u64,
    /// Executed tool calls whose handler reported an error.
    pub tool_calls_failed: u64,
    /// Tool calls beyond `max_tool_calls_per_turn` (not executed).
    pub tool_calls_dropped: u64,
    pub tool_arguments_truncated: u64,
    pub tool_results_truncated: u64,
    pub context_trims: u64,
}

impl AgenticSummary {
    /// `agent_task_success_rate`: succeeded / finished, `0.0` when no task finished.
    #[must_use]
    pub fn task_success_rate(&self) -> f64 {
        if self.tasks_finished == 0 {
            0.0
        } else {
            self.tasks_succeeded as f64 / self.tasks_finished as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_stats_are_exact_nearest_rank() {
        // 1 task with 1 turn, 2 with 2 turns, 1 with 4 turns.
        let s = AgentTurnStats::from_histogram(&[0, 1, 2, 0, 1]);
        assert_eq!(s.samples, 4);
        assert_eq!(s.min, 1.0);
        assert_eq!(s.max, 4.0);
        assert!((s.mean - 2.25).abs() < 1e-12);
        assert_eq!(s.p50, 2.0);
        assert_eq!(s.p90, 4.0);
        assert_eq!(s.p99, 4.0);
        assert_eq!(
            AgentTurnStats::from_histogram(&[0, 0]),
            AgentTurnStats::default()
        );
    }

    #[test]
    fn success_rate_is_over_finished_tasks() {
        let s = AgenticSummary {
            tasks_started: 5,
            tasks_finished: 4,
            tasks_succeeded: 3,
            ..AgenticSummary::default()
        };
        assert!((s.task_success_rate() - 0.75).abs() < 1e-12);
        assert_eq!(AgenticSummary::default().task_success_rate(), 0.0);
    }
}
