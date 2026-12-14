use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use loadbench_core::engine::{DetailedRunSummary, LiveMetricsSnapshot, ScenarioRunner};
use loadbench_core::safety::Redactor;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

/// Lifecycle state of an async load test registered in [`RunRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Stopping,
    Completed,
    Stopped,
    Failed,
}

const DEFAULT_MAX_TERMINAL_ENTRIES: usize = 128;

#[derive(Clone)]
pub(super) struct RunEntry {
    pub(super) run_id: String,
    pub(super) target: String,
    pub(super) status: RunStatus,
    pub(super) runner: Option<Arc<ScenarioRunner>>,
    pub(super) final_live_metrics: Option<LiveMetricsSnapshot>,
    pub(super) effective_policy: loadbench_core::safety::EffectivePolicy,
    pub(super) details: Option<DetailedRunSummary>,
    pub(super) error: Option<String>,
    pub(super) started_at: Instant,
    pub(super) completed_at: Option<SystemTime>,
    pub(super) duration_secs: Option<f64>,
}

/// Thread-safe async `run_id` registry for in-flight and completed MCP load tests.
#[derive(Clone)]
pub struct RunRegistry {
    pub(super) entries: Arc<RwLock<HashMap<String, RunEntry>>>,
    pub(super) max_terminal_entries: usize,
}

impl Default for RunRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl RunRegistry {
    /// Create an empty [`RunRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_terminal_entries(DEFAULT_MAX_TERMINAL_ENTRIES)
    }

    /// Create an empty [`RunRegistry`] retaining at most `max_terminal_entries`
    /// terminal (`Completed`, `Stopped`, `Failed`) entries. Active (`Running`,
    /// `Stopping`) entries are never evicted.
    #[must_use]
    pub fn with_max_terminal_entries(max_terminal_entries: usize) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            max_terminal_entries,
        }
    }
}

pub(super) fn is_terminal_status(status: RunStatus) -> bool {
    matches!(
        status,
        RunStatus::Completed | RunStatus::Stopped | RunStatus::Failed
    )
}

pub(super) fn evict_terminal_entries(
    entries: &mut HashMap<String, RunEntry>,
    max_terminal_entries: usize,
) {
    let mut terminal: Vec<(String, Option<SystemTime>, Instant)> = entries
        .iter()
        .filter(|(_, e)| is_terminal_status(e.status))
        .map(|(id, e)| (id.clone(), e.completed_at, e.started_at))
        .collect();
    if terminal.len() <= max_terminal_entries {
        return;
    }
    terminal.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    let excess = terminal.len() - max_terminal_entries;
    for (id, _, _) in terminal.into_iter().take(excess) {
        entries.remove(&id);
    }
}

pub(super) fn spawn_run_supervisor<E: std::fmt::Display + Send + 'static>(
    registry: RunRegistry,
    run_id: String,
    runner: Arc<ScenarioRunner>,
    started_at: Instant,
    redactor: Redactor,
    runner_handle: tokio::task::JoinHandle<Result<DetailedRunSummary, E>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let join_res = runner_handle.await;
        let snap = runner.live_metrics();
        drop(runner);
        let elapsed = started_at.elapsed().as_secs_f64();
        let completed_at = SystemTime::now();
        let mut guard = registry.entries.write().await;
        if let Some(entry) = guard.get_mut(&run_id) {
            entry.duration_secs = Some(elapsed);
            entry.completed_at = Some(completed_at);
            entry.final_live_metrics = Some(snap);
            entry.runner = None;
            match join_res {
                Ok(Ok(detailed)) => {
                    entry.status = if entry.status == RunStatus::Stopping
                        || detailed.summary.aborted_by_sigint
                    {
                        RunStatus::Stopped
                    } else {
                        RunStatus::Completed
                    };
                    entry.details = Some(detailed);
                }
                Ok(Err(err)) => {
                    entry.status = RunStatus::Failed;
                    entry.error = Some(redactor.scrub_str(&err.to_string()));
                }
                Err(join_err) => {
                    entry.status = RunStatus::Failed;
                    let kind = if join_err.is_panic() {
                        "runner task panicked"
                    } else {
                        "runner task aborted"
                    };
                    entry.error = Some(redactor.scrub_str(&format!("{kind}: {join_err}")));
                }
            }
        }
        evict_terminal_entries(&mut guard, registry.max_terminal_entries);
    })
}
