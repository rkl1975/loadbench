use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use loadbench_core::engine::{LiveMetricsSnapshot, RunSummary, ScenarioRunner};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Sparkline, Table, TableState};
use ratatui::{Frame, Terminal};
use tokio::sync::watch;

const TICK_INTERVAL: Duration = Duration::from_millis(200);
const RPS_HISTORY_CAP: usize = 60;
const FORCE_STOP_WINDOW: Duration = Duration::from_secs(2);
const RATE_STEP_FRACTION: f64 = 0.10;
const MIN_RATE_STEP_RPS: f64 = 1.0;

/// Returns `true` when both stdout and stderr are attached to interactive TTYs.
#[must_use]
pub fn is_interactive_tty() -> bool {
    io::stdout().is_terminal() && io::stderr().is_terminal()
}

/// Decide whether the live TUI should be enabled given CLI flags and TTY state.
///
/// Non-TTY stdout or stderr always disables the TUI (even if `--tui` was passed)
/// so piped/CI runs fall back to clean summary output.
#[must_use]
pub const fn should_enable_tui(
    tui_flag: bool,
    no_tui_flag: bool,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
) -> bool {
    let _ = tui_flag;
    if no_tui_flag {
        return false;
    }
    stdout_is_tty && stderr_is_tty
}

/// Live UI state rendered into each `ratatui` frame.
#[derive(Debug, Clone)]
pub struct TuiState {
    pub target: String,
    pub elapsed: Duration,
    pub live_rps: f64,
    pub avg_rps: f64,
    pub rps_history: Vec<u64>,
    pub snapshot: LiveMetricsSnapshot,
    pub cpu_cores: usize,
    pub tick_lag_ms: f64,
    pub finished: bool,
    pub view: View,
    pub workers: Vec<TuiWorkerRow>,
    pub steps_scroll: usize,
    pub workers_scroll: usize,
    pub errors_scroll: usize,
    /// Last status/feedback line (control outcome, clamp notice, error).
    pub message: String,
    /// Upstream stream staleness/disconnect warning (cleared when fresh metrics arrive).
    pub connection_warning: Option<String>,
    /// Set once the user asked to leave the TUI.
    pub quit: bool,
    stop_requested: bool,
    last_stop_at: Option<Instant>,
    requested_rps: Option<f64>,
    pending_paused: Option<bool>,
    prev_reqs: u64,
    prev_elapsed: Duration,
}

impl TuiState {
    /// Initialize a new [`TuiState`] for a run targeting `target`.
    #[must_use]
    pub fn new(target: impl Into<String>) -> Self {
        let cpu_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            target: target.into(),
            elapsed: Duration::ZERO,
            live_rps: 0.0,
            avg_rps: 0.0,
            rps_history: Vec::with_capacity(RPS_HISTORY_CAP),
            snapshot: empty_snapshot(),
            cpu_cores,
            tick_lag_ms: 0.0,
            finished: false,
            view: View::Overview,
            workers: Vec::new(),
            steps_scroll: 0,
            workers_scroll: 0,
            errors_scroll: 0,
            message: String::new(),
            connection_warning: None,
            quit: false,
            stop_requested: false,
            last_stop_at: None,
            requested_rps: None,
            pending_paused: None,
            prev_reqs: 0,
            prev_elapsed: Duration::ZERO,
        }
    }

    /// Update state from a fresh [`LiveMetricsSnapshot`].
    pub fn update(&mut self, snapshot: LiveMetricsSnapshot, elapsed: Duration, tick_lag_ms: f64) {
        let dt = elapsed
            .saturating_sub(self.prev_elapsed)
            .as_secs_f64()
            .max(1e-6);
        let dreqs = snapshot.http_reqs_total.saturating_sub(self.prev_reqs);
        self.live_rps = (dreqs as f64) / dt;
        let total_secs = elapsed.as_secs_f64();
        self.avg_rps = if total_secs > 0.0 {
            (snapshot.http_reqs_total as f64) / total_secs
        } else {
            0.0
        };

        if self.rps_history.len() >= RPS_HISTORY_CAP {
            self.rps_history.remove(0);
        }
        self.rps_history.push(self.live_rps.round().max(0.0) as u64);

        self.prev_reqs = snapshot.http_reqs_total;
        self.prev_elapsed = elapsed;
        self.elapsed = elapsed;
        self.tick_lag_ms = tick_lag_ms;
        if self.pending_paused == Some(snapshot.paused) {
            self.pending_paused = None;
        }
        if snapshot.rate_override_rps.is_some() {
            self.requested_rps = None;
        }
        self.snapshot = snapshot;
        self.clamp_scrolls();
    }

    /// Current vertical scroll offset for `view` (`0` on `View::Overview`), clamped to valid bounds.
    #[must_use]
    pub fn scroll_offset(&self, view: View) -> usize {
        match view {
            View::Overview => 0,
            View::Steps => self
                .steps_scroll
                .min(self.snapshot.steps.len().saturating_sub(1)),
            View::Workers => self
                .workers_scroll
                .min(self.workers.len().saturating_sub(1)),
            View::Errors => self
                .errors_scroll
                .min(self.snapshot.recent_errors.len().saturating_sub(1)),
        }
    }

    fn clamp_scrolls(&mut self) {
        self.steps_scroll = self
            .steps_scroll
            .min(self.snapshot.steps.len().saturating_sub(1));
        self.workers_scroll = self
            .workers_scroll
            .min(self.workers.len().saturating_sub(1));
        self.errors_scroll = self
            .errors_scroll
            .min(self.snapshot.recent_errors.len().saturating_sub(1));
    }

    fn scroll_view(&mut self, delta: isize) {
        let (slot, len) = match self.view {
            View::Overview => return,
            View::Steps => (&mut self.steps_scroll, self.snapshot.steps.len()),
            View::Workers => (&mut self.workers_scroll, self.workers.len()),
            View::Errors => (&mut self.errors_scroll, self.snapshot.recent_errors.len()),
        };
        let max_idx = len.saturating_sub(1);
        let current = (*slot).min(max_idx);
        *slot = if delta < 0 {
            current.saturating_sub(delta.unsigned_abs())
        } else {
            current.saturating_add(delta as usize).min(max_idx)
        };
    }

    /// Whether the run is (or is about to be) paused, including an unacknowledged toggle.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.pending_paused.unwrap_or(self.snapshot.paused)
    }

    /// Rate that `+`/`-` steps are computed from.
    fn rate_base(&self) -> f64 {
        self.requested_rps
            .or(self.snapshot.rate_override_rps)
            .or(self.snapshot.target_rps)
            .or_else(|| self.snapshot.max_rps.map(|v| v as f64))
            .unwrap_or_else(|| self.live_rps.round())
            .max(MIN_RATE_STEP_RPS)
    }

    /// Handle a key event at the current time. See [`TuiState::handle_key_at`].
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<ControlAction> {
        self.handle_key_at(key, Instant::now())
    }

    /// Pure key-to-action state machine (no terminal I/O; `now` injected for tests).
    ///
    /// Returns the control action the caller must apply, if any. View switching and
    /// quit bookkeeping are applied to `self` directly.
    pub fn handle_key_at(&mut self, key: KeyEvent, now: Instant) -> Option<ControlAction> {
        if key.kind == KeyEventKind::Release {
            return None;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('c' | 'C') if ctrl => self.interrupt_action(now),
            KeyCode::Char(_) if ctrl => None,
            KeyCode::Char('+' | '=') => Some(self.step_rate(1.0)),
            KeyCode::Char('-' | '_') => Some(self.step_rate(-1.0)),
            KeyCode::Char('p' | 'P') => {
                let pause = !self.is_paused();
                self.pending_paused = Some(pause);
                Some(if pause {
                    ControlAction::Pause
                } else {
                    ControlAction::Resume
                })
            }
            KeyCode::Char('1') => self.select(View::Overview),
            KeyCode::Char('2') => self.select(View::Steps),
            KeyCode::Char('3') => self.select(View::Workers),
            KeyCode::Char('4') => self.select(View::Errors),
            KeyCode::Up | KeyCode::Char('k') if !ctrl => {
                self.scroll_view(-1);
                None
            }
            KeyCode::Down | KeyCode::Char('j') if !ctrl => {
                self.scroll_view(1);
                None
            }
            KeyCode::Tab => {
                self.view = self.view.next();
                None
            }
            KeyCode::BackTab => {
                self.view = self.view.prev();
                None
            }
            KeyCode::Char('x' | 'X') => {
                let force = self
                    .last_stop_at
                    .is_some_and(|t| now.saturating_duration_since(t) <= FORCE_STOP_WINDOW);
                self.stop_requested = true;
                if force {
                    self.last_stop_at = None;
                    Some(ControlAction::ForceStop)
                } else {
                    self.last_stop_at = Some(now);
                    Some(ControlAction::Stop)
                }
            }
            KeyCode::Char('q' | 'Q') => self.quit_action(now),
            _ => None,
        }
    }

    fn select(&mut self, view: View) -> Option<ControlAction> {
        self.view = view;
        None
    }

    /// Ctrl+C (raw mode turns it into a key, not a signal) is treated as `SIGINT`, so the run
    /// exits `130`: the first requests a graceful stop, the next (or one after any stop already
    /// in flight) a hard stop and leaves the TUI.
    fn interrupt_action(&mut self, now: Instant) -> Option<ControlAction> {
        let hard = self.stop_requested || self.snapshot.aborted_by_sigint;
        if hard {
            self.quit = true;
        } else {
            self.stop_requested = true;
            self.last_stop_at = Some(now);
        }
        Some(ControlAction::Interrupt { hard })
    }

    /// `q`: operator stop — graceful first, hard when a stop is already in flight.
    /// The TUI exits only once the hard stop was requested (or the run finishes).
    fn quit_action(&mut self, now: Instant) -> Option<ControlAction> {
        if self.stop_requested || self.snapshot.aborted_by_sigint {
            self.quit = true;
            Some(ControlAction::ForceStop)
        } else {
            self.stop_requested = true;
            self.last_stop_at = Some(now);
            Some(ControlAction::Stop)
        }
    }

    fn step_rate(&mut self, sign: f64) -> ControlAction {
        let base = self.rate_base();
        let step = (base * RATE_STEP_FRACTION).max(MIN_RATE_STEP_RPS);
        let rps = (base + sign * step).max(MIN_RATE_STEP_RPS);
        self.requested_rps = Some(rps);
        ControlAction::SetRate { rps }
    }

    /// Record the result of applying an action (updates the status line and rate base).
    pub fn record_outcome(
        &mut self,
        action: ControlAction,
        result: Result<ControlOutcome, String>,
    ) {
        match result {
            Ok(out) => {
                if let Some(rps) = out.applied_rps {
                    self.requested_rps = Some(rps);
                }
                self.message = if out.message.is_empty() {
                    match action {
                        ControlAction::SetRate { rps } => {
                            let applied = out.applied_rps.unwrap_or(rps);
                            if out.clamped {
                                format!("rate clamped to {applied:.0} req/s by policy")
                            } else {
                                format!("rate set to {applied:.0} req/s")
                            }
                        }
                        ControlAction::Pause => "paused".to_string(),
                        ControlAction::Resume => "resumed".to_string(),
                        ControlAction::Stop => {
                            "graceful stop requested (x again: force)".to_string()
                        }
                        ControlAction::ForceStop => "force stop requested".to_string(),
                        ControlAction::Interrupt { hard: false } => {
                            "SIGINT: graceful stop requested (Ctrl+C again: force)".to_string()
                        }
                        ControlAction::Interrupt { hard: true } => {
                            "SIGINT: force stop requested".to_string()
                        }
                    }
                } else {
                    out.message
                };
            }
            Err(err) => {
                match action {
                    ControlAction::SetRate { .. } => self.requested_rps = None,
                    ControlAction::Pause | ControlAction::Resume => self.pending_paused = None,
                    _ => {}
                }
                self.message = format!("control failed: {err}");
            }
        }
    }
}

/// Which screen the TUI shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    #[default]
    Overview,
    Steps,
    Workers,
    Errors,
}

impl View {
    const ALL: [Self; 4] = [Self::Overview, Self::Steps, Self::Workers, Self::Errors];

    fn index(self) -> usize {
        Self::ALL.iter().position(|v| *v == self).unwrap_or(0)
    }

    #[must_use]
    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    #[must_use]
    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    fn title(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview",
            Self::Steps => "2 Steps",
            Self::Workers => "3 Workers",
            Self::Errors => "4 Errors/Breakers",
        }
    }
}

fn empty_snapshot() -> LiveMetricsSnapshot {
    LiveMetricsSnapshot {
        http_reqs_total: 0,
        http_req_failed: 0,
        error_rate: 0.0,
        retries_total: 0,
        check_failures_total: 0,
        extract_failures_total: 0,
        policy_throttled_total: 0,
        completed_iterations: 0,
        p50_service_ms: 0.0,
        p95_service_ms: 0.0,
        p99_service_ms: 0.0,
        max_service_ms: 0.0,
        status_1xx: 0,
        status_2xx: 0,
        status_3xx: 0,
        status_4xx: 0,
        status_5xx: 0,
        status_transport_error: 0,
        in_flight_requests: 0,
        open_pool_connections: 0,
        max_rps: None,
        aborted_by_circuit_breaker: false,
        aborted_by_sigint: false,
        ..Default::default()
    }
}

/// Live control action requested from the TUI (M8 #143).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ControlAction {
    SetRate {
        rps: f64,
    },
    Pause,
    Resume,
    Stop,
    ForceStop,
    /// The Ctrl+C key, treated as `SIGINT` (exit `130`); `hard` for the second one.
    Interrupt {
        hard: bool,
    },
}

/// Result of applying a [`ControlAction`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ControlOutcome {
    pub applied_rps: Option<f64>,
    pub clamped: bool,
    pub message: String,
}

/// One worker row in the cluster TUI view.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TuiWorkerRow {
    pub worker_id: String,
    pub state: String,
    pub rps: f64,
    pub active_vus: u64,
    pub last_heartbeat_ms: u64,
}

/// Source of live metrics and sink for control actions (local runner or cluster attach).
pub trait TuiController: Send + Sync {
    fn label(&self) -> String;
    fn snapshot(&self) -> LiveMetricsSnapshot;
    fn workers(&self) -> Vec<TuiWorkerRow> {
        Vec::new()
    }
    /// Synchronous; the cluster implementation queues to an mpsc task.
    fn apply(&self, action: ControlAction) -> Result<ControlOutcome, String>;
    /// Drain asynchronous control outcomes (e.g., coordinator/RPC errors) since the last poll.
    fn drain_outcomes(&self) -> Vec<(ControlAction, Result<ControlOutcome, String>)> {
        Vec::new()
    }
    /// Upstream connection warning (`Some(...)` when the live stream is disconnected/stale).
    fn connection_status(&self) -> Option<String> {
        None
    }
}

/// [`TuiController`] backed by an in-process [`ScenarioRunner`].
pub struct LocalRunnerController {
    runner: Arc<ScenarioRunner>,
    label: String,
}

impl LocalRunnerController {
    #[must_use]
    pub fn new(runner: Arc<ScenarioRunner>, label: impl Into<String>) -> Self {
        Self {
            runner,
            label: label.into(),
        }
    }
}

impl TuiController for LocalRunnerController {
    fn label(&self) -> String {
        self.label.clone()
    }

    fn snapshot(&self) -> LiveMetricsSnapshot {
        self.runner.live_metrics()
    }

    fn apply(&self, action: ControlAction) -> Result<ControlOutcome, String> {
        match action {
            ControlAction::SetRate { rps } => {
                let out = self.runner.set_rate_override(Some(rps));
                if out.rejected {
                    return Err(format!("invalid rate: {rps}"));
                }
                Ok(ControlOutcome {
                    applied_rps: out.applied_rps,
                    clamped: out.clamped,
                    message: String::new(),
                })
            }
            ControlAction::Pause => {
                self.runner.pause();
                Ok(ControlOutcome::default())
            }
            ControlAction::Resume => {
                self.runner.resume();
                Ok(ControlOutcome::default())
            }
            ControlAction::Stop => {
                self.runner.shutdown_signal().trigger_graceful_stop();
                Ok(ControlOutcome::default())
            }
            ControlAction::ForceStop => {
                self.runner.shutdown_signal().trigger_hard_stop();
                Ok(ControlOutcome::default())
            }
            // Same two-stage path as an OS SIGINT, so the run reports `sigint_triggered()`.
            ControlAction::Interrupt { .. } => {
                self.runner.shutdown_signal().handle_sigint();
                Ok(ControlOutcome::default())
            }
        }
    }
}

#[cfg(all(feature = "cluster", feature = "dashboard"))]
pub use cluster_controller::ClusterTuiController;
#[cfg(feature = "cluster")]
pub use cluster_controller::spawn_coordinator_tui_controller;

/// Cluster [`TuiController`] for `coordinator --tui` and `ui --tui --attach` (M8 #143).
#[cfg(feature = "cluster")]
mod cluster_controller {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use loadbench_cluster::grpc::CoordinatorState;
    use loadbench_cluster::observe::live_event_to_snapshot;
    use loadbench_cluster::pb;
    use loadbench_core::engine::LiveMetricsSnapshot;
    use tokio::sync::{mpsc, watch};

    use super::{ControlAction, ControlOutcome, TuiController, TuiWorkerRow};

    const COORDINATOR_TUI_POLL: Duration = Duration::from_millis(250);

    /// Clamp `requested` to an optional policy ceiling. Returns `(applied, clamped)`.
    #[must_use]
    pub fn clamp_to_policy(requested: u64, max_rps: Option<u64>) -> (u64, bool) {
        match max_rps {
            Some(cap) if requested > cap => (cap, true),
            _ => (requested, false),
        }
    }

    /// Snapshots come from the latest [`pb::ClusterLiveEvent`]; [`TuiController::apply`]
    /// never blocks: actions are queued to an mpsc task that talks to the coordinator
    /// (in-process state or remote RPCs). The returned outcome reports the clamp the
    /// coordinator will apply (`policy_max_rps` from the latest event).
    pub struct ClusterTuiController {
        label: String,
        latest: watch::Receiver<pb::ClusterLiveEvent>,
        actions: mpsc::UnboundedSender<ControlAction>,
        outcomes: std::sync::Mutex<
            mpsc::UnboundedReceiver<(ControlAction, Result<ControlOutcome, String>)>,
        >,
        observe_error: Option<watch::Receiver<Option<String>>>,
    }

    impl ClusterTuiController {
        #[must_use]
        pub fn new(
            label: impl Into<String>,
            latest: watch::Receiver<pb::ClusterLiveEvent>,
            actions: mpsc::UnboundedSender<ControlAction>,
            outcomes: mpsc::UnboundedReceiver<(ControlAction, Result<ControlOutcome, String>)>,
            observe_error: Option<watch::Receiver<Option<String>>>,
        ) -> Self {
            Self {
                label: label.into(),
                latest,
                actions,
                outcomes: std::sync::Mutex::new(outcomes),
                observe_error,
            }
        }
    }

    impl TuiController for ClusterTuiController {
        fn label(&self) -> String {
            self.label.clone()
        }

        fn snapshot(&self) -> LiveMetricsSnapshot {
            live_event_to_snapshot(&self.latest.borrow())
        }

        fn workers(&self) -> Vec<TuiWorkerRow> {
            let ev = self.latest.borrow();
            ev.workers
                .iter()
                .map(|w| TuiWorkerRow {
                    worker_id: w.worker_id.clone(),
                    state: w.state.clone(),
                    rps: w.rate_per_sec as f64,
                    active_vus: w.active_vus,
                    last_heartbeat_ms: if w.last_heartbeat_unix_ms == 0 {
                        0
                    } else {
                        ev.timestamp_unix_ms
                            .saturating_sub(w.last_heartbeat_unix_ms)
                    },
                })
                .collect()
        }

        fn apply(&self, action: ControlAction) -> Result<ControlOutcome, String> {
            let outcome = match action {
                ControlAction::SetRate { rps } => {
                    if !rps.is_finite() || rps <= 0.0 {
                        return Err(format!("invalid rate: {rps}"));
                    }
                    let requested = rps.round().max(1.0) as u64;
                    let (applied, clamped) =
                        clamp_to_policy(requested, self.latest.borrow().policy_max_rps);
                    ControlOutcome {
                        applied_rps: Some(applied as f64),
                        clamped,
                        message: String::new(),
                    }
                }
                _ => ControlOutcome::default(),
            };
            self.actions
                .send(action)
                .map_err(|_| "cluster control channel closed".to_string())?;
            Ok(outcome)
        }

        fn drain_outcomes(&self) -> Vec<(ControlAction, Result<ControlOutcome, String>)> {
            let mut guard = self.outcomes.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            while let Ok(item) = guard.try_recv() {
                out.push(item);
            }
            out
        }

        fn connection_status(&self) -> Option<String> {
            self.observe_error
                .as_ref()
                .and_then(|rx| rx.borrow().clone())
        }
    }

    /// Apply a TUI action to an in-process coordinator. Returns the delivered-worker count.
    pub async fn apply_coordinator_action(
        state: &CoordinatorState,
        action: ControlAction,
    ) -> Result<u32, String> {
        let run_id = state.run_id.as_str();
        let require_active = |what: &str| -> Result<(), String> {
            if state.is_stopped() {
                Err("run is stopping".to_string())
            } else if !state.is_run_dispatched() {
                Err(format!("no active run to {what}"))
            } else {
                Ok(())
            }
        };
        match action {
            ControlAction::SetRate { rps } => {
                if !rps.is_finite() || rps <= 0.0 {
                    return Err(format!("invalid rate: {rps}"));
                }
                require_active("scale")?;
                let (applied, _) = state.clamp_rate(rps.round().max(1.0) as u64);
                Ok(state.broadcast_scale_rate(run_id, applied).await)
            }
            ControlAction::Pause => {
                require_active("pause")?;
                Ok(state.broadcast_pause(run_id, "operator pause (tui)").await)
            }
            ControlAction::Resume => {
                require_active("resume")?;
                Ok(state.broadcast_resume(run_id).await)
            }
            ControlAction::Stop | ControlAction::Interrupt { hard: false } => {
                Ok(state.broadcast_stop(run_id, "operator stop (tui)").await)
            }
            ControlAction::ForceStop | ControlAction::Interrupt { hard: true } => Ok(state
                .broadcast_force_stop(run_id, "operator force stop (tui)")
                .await),
        }
    }

    /// `coordinator --tui`: poll `CoordinatorState::live_event` and execute queued actions.
    /// The task ends when the controller is dropped. A Ctrl+C key
    /// ([`ControlAction::Interrupt`]) sets `interrupted` before the stop is broadcast, so the
    /// coordinator reports it as `SIGINT` (exit `130`).
    #[must_use]
    pub fn spawn_coordinator_tui_controller(
        state: Arc<CoordinatorState>,
        label: impl Into<String>,
        interrupted: Arc<AtomicBool>,
    ) -> (Arc<ClusterTuiController>, tokio::task::JoinHandle<()>) {
        let (latest_tx, latest_rx) = watch::channel(pb::ClusterLiveEvent::default());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (outcomes_tx, outcomes_rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(COORDINATOR_TUI_POLL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if latest_tx.send(state.live_event().await).is_err() {
                            break;
                        }
                    }
                    action = rx.recv() => match action {
                        Some(action) => {
                            if matches!(action, ControlAction::Interrupt { .. }) {
                                interrupted.store(true, Ordering::SeqCst);
                            }
                            if let Err(err) = apply_coordinator_action(&state, action).await {
                                let _ = outcomes_tx.send((action, Err(err)));
                            }
                        }
                        None => break,
                    }
                }
            }
        });
        (
            Arc::new(ClusterTuiController::new(
                label,
                latest_rx,
                tx,
                outcomes_rx,
                None,
            )),
            handle,
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn event(policy_max_rps: Option<u64>) -> pb::ClusterLiveEvent {
            pb::ClusterLiveEvent {
                run_id: "r1".to_string(),
                timestamp_unix_ms: 5_000,
                status: "running".to_string(),
                http_reqs_total: 77,
                target_rate_per_sec: 40,
                policy_max_rps,
                paused: true,
                workers: vec![pb::WorkerLiveStatus {
                    worker_id: "w1".to_string(),
                    state: "paused".to_string(),
                    active_vus: 4,
                    last_heartbeat_unix_ms: 4_900,
                    rate_per_sec: 40,
                    ..Default::default()
                }],
                ..Default::default()
            }
        }

        #[test]
        fn cluster_controller_snapshot_workers_and_clamped_apply() {
            let (_latest_tx, latest_rx) = watch::channel(event(Some(50)));
            let (tx, mut rx) = mpsc::unbounded_channel();
            let (_outcomes_tx, outcomes_rx) = mpsc::unbounded_channel();
            let ctl = ClusterTuiController::new("cluster test", latest_rx, tx, outcomes_rx, None);

            let snap = ctl.snapshot();
            assert_eq!(snap.http_reqs_total, 77);
            assert!(snap.paused);
            assert_eq!(snap.max_rps, Some(50));
            assert_eq!(snap.target_rps, Some(40.0));

            let rows = ctl.workers();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].worker_id, "w1");
            assert_eq!(rows[0].active_vus, 4);
            assert_eq!(rows[0].last_heartbeat_ms, 100);

            let out = ctl.apply(ControlAction::SetRate { rps: 120.0 }).unwrap();
            assert_eq!(out.applied_rps, Some(50.0));
            assert!(out.clamped);
            assert_eq!(
                rx.try_recv().unwrap(),
                ControlAction::SetRate { rps: 120.0 }
            );

            let out = ctl.apply(ControlAction::SetRate { rps: 30.0 }).unwrap();
            assert_eq!(out.applied_rps, Some(30.0));
            assert!(!out.clamped);

            assert!(ctl.apply(ControlAction::SetRate { rps: f64::NAN }).is_err());
            assert!(ctl.apply(ControlAction::SetRate { rps: -1.0 }).is_err());

            ctl.apply(ControlAction::Pause).unwrap();
            assert_eq!(rx.try_recv().unwrap(), ControlAction::SetRate { rps: 30.0 });
            assert_eq!(rx.try_recv().unwrap(), ControlAction::Pause);

            drop(rx);
            assert!(ctl.apply(ControlAction::Resume).is_err());
        }

        #[tokio::test]
        async fn coordinator_actions_require_dispatched_run_and_clamp() {
            let state = Arc::new(
                CoordinatorState::new("tui-run", Duration::from_secs(5), None)
                    .with_operator_policy(loadbench_core::safety::OperatorPolicy {
                        max_rps: Some(25),
                        ..Default::default()
                    }),
            );
            assert!(
                apply_coordinator_action(&state, ControlAction::Pause)
                    .await
                    .unwrap_err()
                    .contains("no active run")
            );
            assert!(
                apply_coordinator_action(&state, ControlAction::SetRate { rps: 10.0 })
                    .await
                    .is_err()
            );
            assert_eq!(state.clamp_rate(100), (25, true));
            assert_eq!(
                apply_coordinator_action(&state, ControlAction::Stop).await,
                Ok(0)
            );
            assert!(state.is_stopped());
        }

        #[tokio::test]
        async fn spawned_coordinator_controller_publishes_live_events() {
            let state = Arc::new(CoordinatorState::new(
                "tui-live",
                Duration::from_secs(5),
                None,
            ));
            let interrupted = Arc::new(AtomicBool::new(false));
            let (ctl, handle) = spawn_coordinator_tui_controller(
                Arc::clone(&state),
                "coord",
                Arc::clone(&interrupted),
            );
            let mut seen = false;
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_millis(25)).await;
                if ctl.latest.borrow().run_id == "tui-live" {
                    seen = true;
                    break;
                }
            }
            assert!(seen, "controller never received a live event");
            assert_eq!(ctl.label(), "coord");
            ctl.apply(ControlAction::ForceStop).unwrap();
            for _ in 0..40 {
                if state.is_stopped() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(state.is_stopped());
            // An operator force stop is not a SIGINT.
            assert!(!interrupted.load(Ordering::SeqCst));
            drop(ctl);
            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("controller task ends when the controller is dropped")
                .unwrap();
        }

        #[tokio::test]
        async fn coordinator_ctrl_c_key_marks_sigint_before_stopping() {
            let state = Arc::new(CoordinatorState::new(
                "tui-sigint",
                Duration::from_secs(5),
                None,
            ));
            let interrupted = Arc::new(AtomicBool::new(false));
            let (ctl, handle) = spawn_coordinator_tui_controller(
                Arc::clone(&state),
                "coord",
                Arc::clone(&interrupted),
            );
            ctl.apply(ControlAction::Interrupt { hard: false }).unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !state.is_stopped() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(state.is_stopped(), "Ctrl+C key stops the coordinator run");
            // Set before the stop broadcast, so whoever sees the stop also sees the SIGINT.
            assert!(interrupted.load(Ordering::SeqCst));
            drop(ctl);
            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .unwrap()
                .unwrap();
        }

        #[tokio::test]
        async fn coordinator_controller_pushes_err_outcome_on_failed_action() {
            let state = Arc::new(CoordinatorState::new(
                "tui-err",
                Duration::from_secs(5),
                None,
            ));
            let (ctl, handle) = spawn_coordinator_tui_controller(
                Arc::clone(&state),
                "coord",
                Arc::new(AtomicBool::new(false)),
            );
            ctl.apply(ControlAction::Pause).unwrap();
            let mut drained = Vec::new();
            for _ in 0..40 {
                drained = ctl.drain_outcomes();
                if !drained.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert_eq!(drained.len(), 1);
            assert_eq!(drained[0].0, ControlAction::Pause);
            let err = drained[0]
                .1
                .as_ref()
                .expect_err("pause without active run must surface error");
            assert!(err.contains("no active run"), "unexpected error: {err}");
            drop(ctl);
            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .unwrap()
                .unwrap();
        }

        #[test]
        fn cluster_controller_drains_async_error_and_clears_pending_pause_and_rate() {
            let (_latest_tx, latest_rx) = watch::channel(event(Some(100)));
            let (actions_tx, mut actions_rx) = mpsc::unbounded_channel();
            let (outcomes_tx, outcomes_rx) = mpsc::unbounded_channel();
            let (err_tx, err_rx) = watch::channel(None::<String>);
            let ctl = ClusterTuiController::new(
                "cluster",
                latest_rx,
                actions_tx,
                outcomes_rx,
                Some(err_rx),
            );

            let mut state = crate::tui::TuiState::new("cluster");
            state.snapshot = ctl.snapshot();
            assert!(state.is_paused());

            // Simulate 'p' (Resume) and '+' (SetRate) optimistic state changes.
            let p_action = state
                .handle_key(crossterm::event::KeyEvent::new(
                    crossterm::event::KeyCode::Char('p'),
                    crossterm::event::KeyModifiers::NONE,
                ))
                .unwrap();
            assert_eq!(p_action, ControlAction::Resume);
            let p_res = ctl.apply(p_action);
            state.record_outcome(p_action, p_res);
            assert!(!state.is_paused());

            let r_action = state
                .handle_key(crossterm::event::KeyEvent::new(
                    crossterm::event::KeyCode::Char('+'),
                    crossterm::event::KeyModifiers::NONE,
                ))
                .unwrap();
            let r_res = ctl.apply(r_action);
            state.record_outcome(r_action, r_res);
            assert!(state.requested_rps.is_some());

            assert_eq!(actions_rx.try_recv().unwrap(), ControlAction::Resume);
            assert_eq!(actions_rx.try_recv().unwrap(), r_action);

            // Async worker reports RPC failures back through outcomes_tx.
            outcomes_tx
                .send((p_action, Err("no active run".to_string())))
                .unwrap();
            outcomes_tx
                .send((r_action, Err("rpc failed".to_string())))
                .unwrap();
            err_tx
                .send(Some("ObserveCluster disconnected".to_string()))
                .unwrap();

            crate::tui::sync_controller_feedback(&mut state, &ctl);
            assert!(
                state.is_paused(),
                "failed Resume should clear pending_paused back to snapshot.paused=true"
            );
            assert!(
                state.requested_rps.is_none(),
                "failed SetRate should clear optimistic requested_rps"
            );
            assert!(
                state.message.contains("control failed: rpc failed"),
                "unexpected message: {}",
                state.message
            );
            assert_eq!(
                state.connection_warning.as_deref(),
                Some("ObserveCluster disconnected")
            );
            assert!(ctl.drain_outcomes().is_empty());

            // Clearing the observe error clears connection_warning on next sync.
            err_tx.send(None).unwrap();
            crate::tui::sync_controller_feedback(&mut state, &ctl);
            assert_eq!(state.connection_warning, None);
        }
    }
}

fn sync_controller_feedback(state: &mut TuiState, controller: &dyn TuiController) {
    for (action, result) in controller.drain_outcomes() {
        state.record_outcome(action, result);
    }
    state.connection_warning = controller.connection_status();
}

/// Interactive controlled TUI loop until `finished` flips to `true` or the user quits.
pub async fn run_controlled_tui(
    controller: Arc<dyn TuiController>,
    mut finished: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let mut terminal = TerminalGuard::enter()?;
    let _guard = TerminalGuard;

    let mut state = TuiState::new(controller.label());
    let start = Instant::now();
    let mut last_tick = Instant::now();
    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if *finished.borrow() {
            state.finished = true;
            sync_controller_feedback(&mut state, controller.as_ref());
            state.update(controller.snapshot(), start.elapsed(), 0.0);
            state.workers = controller.workers();
            state.clamp_scrolls();
            terminal.draw(|f| render_frame(f, &state))?;
            return Ok(());
        }
        tokio::select! {
            _ = finished.changed() => {}
            _ = ticker.tick() => {
                let now = Instant::now();
                let lag_ms = now
                    .duration_since(last_tick)
                    .saturating_sub(TICK_INTERVAL)
                    .as_secs_f64()
                    * 1000.0;
                last_tick = now;

                sync_controller_feedback(&mut state, controller.as_ref());

                while event::poll(Duration::ZERO).unwrap_or(false) {
                    if let Ok(Event::Key(key)) = event::read()
                        && let Some(action) = state.handle_key(key)
                    {
                        let result = controller.apply(action);
                        state.record_outcome(action, result);
                    }
                }
                if state.quit {
                    return Ok(());
                }

                state.update(controller.snapshot(), start.elapsed(), lag_ms);
                state.workers = controller.workers();
                state.clamp_scrolls();
                terminal.draw(|f| render_frame(f, &state))?;
            }
        }
    }
}

/// Render a single frame of the live loadbench TUI (selected view plus footer).
pub fn render_frame(frame: &mut Frame<'_>, state: &TuiState) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(1)])
        .split(frame.area());
    if state.view == View::Overview {
        let root = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(6),
                Constraint::Min(8),
                Constraint::Length(5),
            ])
            .split(outer[0]);
        render_header(frame, root[0], state);
        render_throughput(frame, root[1], state);
        render_middle(frame, root[2], state);
        render_health(frame, root[3], state);
    } else {
        let root = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(5)])
            .split(outer[0]);
        render_header(frame, root[0], state);
        match state.view {
            View::Steps => render_steps(frame, root[1], state),
            View::Workers => render_workers(frame, root[1], state),
            _ => render_errors(frame, root[1], state),
        }
    }
    render_footer(frame, outer[1], state);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let help = "+/- rate  p pause  1-4/Tab view  x stop (xx force)  q quit";
    let text = if !state.message.is_empty() {
        format!("{}  |  {help}", state.message)
    } else if let Some(warn) = &state.connection_warning {
        format!("STALE: {warn}  |  {help}")
    } else {
        help.to_string()
    };
    frame.render_widget(Paragraph::new(text), area);
}

fn render_steps(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let rows: Vec<Row> = state
        .snapshot
        .steps
        .iter()
        .map(|s| {
            Row::new([
                format!("{}/{}", s.scenario, s.step),
                s.count.to_string(),
                s.errors.to_string(),
                format!("{:.2}", s.p50_ms),
                format!("{:.2}", s.p95_ms),
                format!("{:.2}", s.p99_ms),
                format!("{:.2}", s.max_ms),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Min(20),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new([
            "Step", "Count", "Errors", "p50 ms", "p95 ms", "p99 ms", "max ms",
        ])
        .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Per-step latency"),
    );
    let mut table_state = TableState::default().with_offset(state.scroll_offset(View::Steps));
    frame.render_stateful_widget(table, area, &mut table_state);
}

fn render_workers(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let block = Block::default().borders(Borders::ALL).title("Workers");
    if state.workers.is_empty() {
        frame.render_widget(Paragraph::new("No workers (local run)").block(block), area);
        return;
    }
    let rows: Vec<Row> = state
        .workers
        .iter()
        .map(|w| {
            Row::new([
                w.worker_id.clone(),
                w.state.clone(),
                format!("{:.1}", w.rps),
                w.active_vus.to_string(),
                format!("{} ms", w.last_heartbeat_ms),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Min(16),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(14),
        ],
    )
    .header(
        Row::new(["Worker", "State", "RPS", "VUs", "Heartbeat age"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(block);
    let mut table_state = TableState::default().with_offset(state.scroll_offset(View::Workers));
    frame.render_stateful_widget(table, area, &mut table_state);
}

fn render_errors(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let cols = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(8), Constraint::Min(4)])
        .split(area);

    let margin_rows: Vec<Row> = state
        .snapshot
        .breaker_margins
        .iter()
        .map(|m| {
            let style = if m.tripped {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Row::new([
                m.name.clone(),
                format!("{:.3}", m.current),
                format!("{:.3}", m.limit),
                format!("{:.3}", m.margin),
                if m.tripped { "TRIPPED" } else { "ok" }.to_string(),
            ])
            .style(style)
        })
        .collect();
    let margins = Table::new(
        margin_rows,
        [
            Constraint::Min(18),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(9),
        ],
    )
    .header(
        Row::new(["Breaker", "Current", "Limit", "Margin", "State"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Breaker margins"),
    );
    frame.render_widget(margins, cols[0]);

    let lines: Vec<Line> = state
        .snapshot
        .recent_errors
        .iter()
        .rev()
        .map(|e| {
            let status = e.status.map_or_else(|| "-".to_string(), |s| s.to_string());
            Line::from(format!(
                "{} {}/{} [{status}] {}",
                e.timestamp_ms, e.scenario, e.step, e.error
            ))
        })
        .collect();
    let body = if lines.is_empty() {
        vec![Line::from("no recent errors")]
    } else {
        lines
    };
    let offset = state.scroll_offset(View::Errors);
    frame.render_widget(
        Paragraph::new(body)
            .scroll((u16::try_from(offset).unwrap_or(u16::MAX), 0))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Recent errors"),
            ),
        cols[1],
    );
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let (status_label, status_color) = if state.snapshot.aborted_by_circuit_breaker {
        ("ABORTED (CIRCUIT BREAKER)", Color::Red)
    } else if state.snapshot.aborted_by_sigint {
        ("STOPPING (SIGINT)", Color::Yellow)
    } else if state.finished {
        ("COMPLETED", Color::Green)
    } else if state.connection_warning.is_some() {
        ("STALE (DISCONNECTED)", Color::Red)
    } else if state.is_paused() {
        ("PAUSED", Color::Yellow)
    } else {
        ("RUNNING", Color::Cyan)
    };

    let header_line = Line::from(vec![
        Span::styled(
            " loadbench ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  Target: "),
        Span::styled(&state.target, Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(format!(
            "  |  Elapsed: {:.1}s  |  ",
            state.elapsed.as_secs_f64()
        )),
        Span::styled(
            status_label,
            Style::default()
                .fg(status_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  |  [{}]", state.view.title())),
    ]);

    let block = Block::default().borders(Borders::ALL).title("Live Run");
    frame.render_widget(Paragraph::new(header_line).block(block), area);
}

fn render_throughput(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);

    let max_rps_str = state
        .snapshot
        .max_rps
        .map_or_else(|| "unbounded".to_string(), |v| format!("{v} req/s"));

    let summary_lines = vec![
        Line::from(vec![
            Span::raw("Live RPS: "),
            Span::styled(
                format!("{:.1}", state.live_rps),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("   Avg RPS: {:.1}", state.avg_rps)),
        ]),
        Line::from(format!(
            "Requests: {}   Iterations: {}",
            state.snapshot.http_reqs_total, state.snapshot.completed_iterations
        )),
        Line::from(format!("Max RPS Ceiling: {max_rps_str}")),
    ];

    let stats_block = Block::default().borders(Borders::ALL).title("Throughput");
    frame.render_widget(Paragraph::new(summary_lines).block(stats_block), cols[0]);

    let spark_block = Block::default()
        .borders(Borders::ALL)
        .title("Live RPS History");
    let sparkline = Sparkline::default()
        .block(spark_block)
        .data(&state.rps_history)
        .style(Style::default().fg(Color::Cyan));
    frame.render_widget(sparkline, cols[1]);
}

fn render_middle(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let latency_rows = [
        Row::new([
            "p50".to_string(),
            format!("{:.2} ms", state.snapshot.p50_service_ms),
        ]),
        Row::new([
            "p95".to_string(),
            format!("{:.2} ms", state.snapshot.p95_service_ms),
        ]),
        Row::new([
            "p99".to_string(),
            format!("{:.2} ms", state.snapshot.p99_service_ms),
        ]),
        Row::new([
            "max".to_string(),
            format!("{:.2} ms", state.snapshot.max_service_ms),
        ]),
    ];
    let latency_table = Table::new(latency_rows, [Constraint::Length(10), Constraint::Min(12)])
        .header(
            Row::new(["Percentile", "Service Latency"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Latency Histogram"),
        );
    frame.render_widget(latency_table, cols[0]);

    let err_style = if state.snapshot.http_req_failed > 0 {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Green)
    };
    let status_lines = vec![
        Line::from(format!(
            "1xx: {}   2xx: {}   3xx: {}",
            state.snapshot.status_1xx, state.snapshot.status_2xx, state.snapshot.status_3xx
        )),
        Line::from(format!(
            "4xx: {}   5xx: {}   transport_err: {}",
            state.snapshot.status_4xx,
            state.snapshot.status_5xx,
            state.snapshot.status_transport_error
        )),
        Line::from(vec![
            Span::raw("Errors: "),
            Span::styled(
                format!(
                    "{} ({:.2}%)",
                    state.snapshot.http_req_failed,
                    state.snapshot.error_rate * 100.0
                ),
                err_style,
            ),
        ]),
        Line::from(format!(
            "Check Fails: {}   Extract Fails: {}",
            state.snapshot.check_failures_total, state.snapshot.extract_failures_total
        )),
    ];
    let status_block = Block::default()
        .borders(Borders::ALL)
        .title("Status Codes & Errors");
    frame.render_widget(Paragraph::new(status_lines).block(status_block), cols[1]);
}

fn render_health(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let lines = vec![
        Line::from(format!(
            "CPU Cores: {}   Loop Lag: {:.1} ms   In-Flight Reqs: {}   Open Pool Sockets: {}",
            state.cpu_cores,
            state.tick_lag_ms,
            state.snapshot.in_flight_requests,
            state.snapshot.open_pool_connections,
        )),
        Line::from(format!(
            "Retries: {}   Policy Throttled: {}",
            state.snapshot.retries_total, state.snapshot.policy_throttled_total,
        )),
    ];
    let block = Block::default()
        .borders(Borders::ALL)
        .title("Generator CPU & Socket Health");
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Terminal<CrosstermBackend<io::Stdout>>> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(term) => Ok(term),
            Err(err) => {
                let _ = disable_raw_mode();
                let mut out = io::stdout();
                let _ = execute!(out, LeaveAlternateScreen);
                Err(err)
            }
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
    }
}

/// Execute `runner` while rendering the live `ratatui` dashboard.
///
/// Falls back to non-TUI execution if stdout/stderr is not an interactive TTY.
///
/// The run uses `run(false)` (no listener of its own); every OS `SIGINT` the process-wide
/// `sigint` latch observes — e.g. an external `kill -INT` — is forwarded to the runner for the
/// whole run (during the TUI and after it closes), and the Ctrl+C key does the same through
/// [`ControlAction::Interrupt`], so both exit `130`.
pub async fn run_with_tui(
    runner: Arc<ScenarioRunner>,
    target: String,
    sigint: &crate::exit_codes::SigintLatch,
) -> Result<RunSummary, crate::commands::run::RunOutcomeError> {
    let forwarder = sigint.forward_to(Arc::clone(runner.shutdown_signal()));
    if !is_interactive_tty() {
        // No TUI: still `run(false)` + the latch's forwarder, so no SIGINT is missed or
        // counted twice.
        return runner
            .run(false)
            .await
            .map_err(crate::commands::run::RunOutcomeError::Runner);
    }

    let controller: Arc<dyn TuiController> =
        Arc::new(LocalRunnerController::new(Arc::clone(&runner), target));
    let (finished_tx, finished_rx) = watch::channel(false);
    let run_runner = Arc::clone(&runner);
    let run_handle = tokio::spawn(async move {
        let res = run_runner.run(false).await;
        let _ = finished_tx.send(true);
        res
    });

    // Terminal setup / draw failures are non-fatal: the run proceeds without a UI (and stays
    // stoppable through the forwarded SIGINT).
    let _ = run_controlled_tui(controller, finished_rx).await;

    let joined = run_handle.await;
    drop(forwarder);
    match joined {
        Ok(inner) => inner.map_err(crate::commands::run::RunOutcomeError::Runner),
        Err(join_err) => Err(crate::commands::run::RunOutcomeError::Other(
            join_err.to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn buffer_to_string(backend: &TestBackend) -> String {
        let buf = backend.buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn non_tty_auto_disables_tui_even_when_flag_is_set() {
        assert!(!should_enable_tui(true, false, false, false));
        assert!(!should_enable_tui(true, false, false, true));
        assert!(!should_enable_tui(true, false, true, false));
        assert!(!should_enable_tui(false, false, false, false));
        assert!(!should_enable_tui(true, true, true, true));
        assert!(should_enable_tui(true, false, true, true));
        assert!(should_enable_tui(false, false, true, true));
    }

    #[test]
    fn test_backend_renders_rps_percentiles_status_errors_and_health() {
        let backend = TestBackend::new(100, 26);
        let mut terminal = Terminal::new(backend).unwrap();

        let mut state = TuiState::new("https://api.example.com");
        state.cpu_cores = 8;

        let snap1 = LiveMetricsSnapshot {
            http_reqs_total: 500,
            http_req_failed: 12,
            error_rate: 0.024,
            retries_total: 4,
            check_failures_total: 7,
            extract_failures_total: 1,
            policy_throttled_total: 3,
            completed_iterations: 250,
            p50_service_ms: 12.34,
            p95_service_ms: 45.67,
            p99_service_ms: 89.10,
            max_service_ms: 142.50,
            status_1xx: 0,
            status_2xx: 488,
            status_3xx: 0,
            status_4xx: 9,
            status_5xx: 2,
            status_transport_error: 1,
            in_flight_requests: 16,
            open_pool_connections: 8,
            max_rps: Some(1000),
            aborted_by_circuit_breaker: false,
            aborted_by_sigint: false,
            ..Default::default()
        };
        state.update(snap1, Duration::from_secs(2), 1.5);

        terminal.draw(|f| render_frame(f, &state)).unwrap();
        let screen = buffer_to_string(terminal.backend());

        assert!(
            screen.contains("https://api.example.com"),
            "missing target:\n{screen}"
        );
        assert!(screen.contains("250.0"), "missing live/avg RPS:\n{screen}");
        assert!(screen.contains("12.34 ms"), "missing p50:\n{screen}");
        assert!(screen.contains("45.67 ms"), "missing p95:\n{screen}");
        assert!(screen.contains("89.10 ms"), "missing p99:\n{screen}");
        assert!(screen.contains("142.50 ms"), "missing max:\n{screen}");
        assert!(screen.contains("2xx: 488"), "missing 2xx count:\n{screen}");
        assert!(screen.contains("4xx: 9"), "missing 4xx count:\n{screen}");
        assert!(screen.contains("5xx: 2"), "missing 5xx count:\n{screen}");
        assert!(
            screen.contains("transport_err: 1"),
            "missing transport_err:\n{screen}"
        );
        assert!(
            screen.contains("12 (2.40%)"),
            "missing error count/rate:\n{screen}"
        );
        assert!(
            screen.contains("CPU Cores: 8"),
            "missing CPU cores:\n{screen}"
        );
        assert!(
            screen.contains("In-Flight Reqs: 16"),
            "missing in-flight:\n{screen}"
        );
        assert!(
            screen.contains("Open Pool Sockets: 8"),
            "missing pool sockets:\n{screen}"
        );
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn ch(c: char) -> KeyEvent {
        key(KeyCode::Char(c))
    }

    fn state_with_rate(rps: f64) -> TuiState {
        let mut s = TuiState::new("t");
        s.snapshot.rate_override_rps = Some(rps);
        s
    }

    #[test]
    fn plus_minus_step_ten_percent() {
        let mut s = state_with_rate(100.0);
        match s.handle_key(ch('+')) {
            Some(ControlAction::SetRate { rps }) => assert!((rps - 110.0).abs() < 1e-9),
            other => panic!("unexpected {other:?}"),
        }
        let mut s = state_with_rate(100.0);
        match s.handle_key(ch('-')) {
            Some(ControlAction::SetRate { rps }) => assert!((rps - 90.0).abs() < 1e-9),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rate_min_step_one_and_floor() {
        let mut s = state_with_rate(5.0);
        assert_eq!(
            s.handle_key(ch('+')),
            Some(ControlAction::SetRate { rps: 6.0 })
        );
        let mut s = state_with_rate(1.0);
        assert_eq!(
            s.handle_key(ch('-')),
            Some(ControlAction::SetRate { rps: 1.0 })
        );
    }

    #[test]
    fn rate_steps_compound_until_snapshot_catches_up() {
        let mut s = state_with_rate(100.0);
        s.handle_key(ch('+'));
        match s.handle_key(ch('+')) {
            Some(ControlAction::SetRate { rps }) => assert!((rps - 121.0).abs() < 1e-9),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn clamp_outcome_is_reported_and_becomes_base() {
        let mut s = state_with_rate(100.0);
        let action = s.handle_key(ch('+')).unwrap();
        s.record_outcome(
            action,
            Ok(ControlOutcome {
                applied_rps: Some(105.0),
                clamped: true,
                message: String::new(),
            }),
        );
        assert!(s.message.contains("clamped to 105"), "{}", s.message);
        match s.handle_key(ch('+')) {
            Some(ControlAction::SetRate { rps }) => assert!((rps - 115.5).abs() < 1e-9),
            other => panic!("unexpected {other:?}"),
        }
        s.record_outcome(action, Err("boom".into()));
        assert!(s.message.contains("boom"));
    }

    #[test]
    fn p_toggles_pause_resume() {
        let mut s = TuiState::new("t");
        assert_eq!(s.handle_key(ch('p')), Some(ControlAction::Pause));
        assert!(s.is_paused());
        assert_eq!(s.handle_key(ch('p')), Some(ControlAction::Resume));
        assert!(!s.is_paused());
        // snapshot confirmation clears the pending toggle
        assert_eq!(s.handle_key(ch('p')), Some(ControlAction::Pause));
        let snap = LiveMetricsSnapshot {
            paused: true,
            ..Default::default()
        };
        s.update(snap, Duration::from_secs(1), 0.0);
        assert!(s.is_paused());
        assert_eq!(s.handle_key(ch('p')), Some(ControlAction::Resume));
    }

    #[test]
    fn number_keys_and_tab_switch_views() {
        let mut s = TuiState::new("t");
        assert_eq!(s.view, View::Overview);
        for (c, v) in [
            ('2', View::Steps),
            ('3', View::Workers),
            ('4', View::Errors),
            ('1', View::Overview),
        ] {
            assert_eq!(s.handle_key(ch(c)), None);
            assert_eq!(s.view, v);
        }
        s.handle_key(key(KeyCode::Tab));
        assert_eq!(s.view, View::Steps);
        s.handle_key(key(KeyCode::Tab));
        s.handle_key(key(KeyCode::Tab));
        s.handle_key(key(KeyCode::Tab));
        assert_eq!(s.view, View::Overview);
        s.handle_key(key(KeyCode::BackTab));
        assert_eq!(s.view, View::Errors);
    }

    #[test]
    fn x_stops_then_force_stops_within_two_seconds() {
        let mut s = TuiState::new("t");
        let t0 = Instant::now();
        assert_eq!(s.handle_key_at(ch('x'), t0), Some(ControlAction::Stop));
        assert_eq!(
            s.handle_key_at(ch('x'), t0 + Duration::from_millis(1500)),
            Some(ControlAction::ForceStop)
        );
    }

    #[test]
    fn second_x_after_window_is_graceful_again() {
        let mut s = TuiState::new("t");
        let t0 = Instant::now();
        assert_eq!(s.handle_key_at(ch('x'), t0), Some(ControlAction::Stop));
        assert_eq!(
            s.handle_key_at(ch('x'), t0 + Duration::from_millis(2500)),
            Some(ControlAction::Stop)
        );
    }

    #[test]
    fn q_stops_gracefully_then_forces_and_quits() {
        let mut s = TuiState::new("t");
        assert_eq!(s.handle_key(ch('q')), Some(ControlAction::Stop));
        assert!(!s.quit);
        assert_eq!(s.handle_key(ch('q')), Some(ControlAction::ForceStop));
        assert!(s.quit);
    }

    #[test]
    fn ctrl_c_key_is_a_sigint_interrupt_and_other_ctrl_chars_are_ignored() {
        let mut s = TuiState::new("t");
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(
            s.handle_key(ctrl_c),
            Some(ControlAction::Interrupt { hard: false })
        );
        assert!(!s.quit);
        assert_eq!(
            s.handle_key(ctrl_c),
            Some(ControlAction::Interrupt { hard: true })
        );
        assert!(s.quit);
        // Upper-case C with Ctrl (e.g. caps lock) is the same key.
        let ctrl_upper = KeyEvent::new(KeyCode::Char('C'), KeyModifiers::CONTROL);
        assert_eq!(
            TuiState::new("t").handle_key(ctrl_upper),
            Some(ControlAction::Interrupt { hard: false })
        );
        // Ctrl+C after an operator stop (q / x) escalates to a hard SIGINT stop.
        let mut s = TuiState::new("t");
        assert_eq!(s.handle_key(ch('x')), Some(ControlAction::Stop));
        assert_eq!(
            s.handle_key(ctrl_c),
            Some(ControlAction::Interrupt { hard: true })
        );
        assert!(s.quit);
        // q / x stay operator stops (not SIGINT).
        let mut s = TuiState::new("t");
        assert_eq!(s.handle_key(ch('q')), Some(ControlAction::Stop));
        let ctrl_p = KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL);
        assert_eq!(TuiState::new("t").handle_key(ctrl_p), None);
    }

    #[test]
    fn interrupt_outcome_messages_name_sigint() {
        let mut s = TuiState::new("t");
        s.record_outcome(
            ControlAction::Interrupt { hard: false },
            Ok(ControlOutcome::default()),
        );
        assert_eq!(
            s.message,
            "SIGINT: graceful stop requested (Ctrl+C again: force)"
        );
        s.record_outcome(
            ControlAction::Interrupt { hard: true },
            Ok(ControlOutcome::default()),
        );
        assert_eq!(s.message, "SIGINT: force stop requested");
    }

    #[test]
    fn release_events_and_unknown_keys_are_ignored() {
        let mut s = TuiState::new("t");
        let mut rel = ch('x');
        rel.kind = KeyEventKind::Release;
        assert_eq!(s.handle_key(rel), None);
        assert_eq!(s.handle_key(ch('z')), None);
        assert_eq!(s.view, View::Overview);
    }

    #[test]
    fn new_views_render_snapshot_fields() {
        use loadbench_core::engine::{BreakerMargin, ErrorTailEntry, StepLatencySnapshot};
        let mut s = TuiState::new("t");
        s.snapshot.steps = vec![StepLatencySnapshot {
            scenario: "checkout".into(),
            step: "pay".into(),
            count: 77,
            errors: 3,
            p50_ms: 1.5,
            p95_ms: 2.5,
            p99_ms: 3.5,
            max_ms: 9.5,
        }];
        s.snapshot.recent_errors = vec![ErrorTailEntry {
            timestamp_ms: 5,
            scenario: "checkout".into(),
            step: "pay".into(),
            status: Some(503),
            error: "upstream unavailable".into(),
        }];
        s.snapshot.breaker_margins = vec![BreakerMargin {
            name: "error_rate".into(),
            current: 0.1,
            limit: 0.5,
            margin: 0.4,
            tripped: false,
        }];
        s.workers = vec![TuiWorkerRow {
            worker_id: "w-1".into(),
            state: "running".into(),
            rps: 12.5,
            active_vus: 4,
            last_heartbeat_ms: 30,
        }];
        let draw = |s: &TuiState| {
            let mut t = Terminal::new(TestBackend::new(100, 26)).unwrap();
            t.draw(|f| render_frame(f, s)).unwrap();
            buffer_to_string(t.backend())
        };
        s.view = View::Steps;
        assert!(draw(&s).contains("checkout/pay"));
        s.view = View::Workers;
        assert!(draw(&s).contains("w-1"));
        s.view = View::Errors;
        let screen = draw(&s);
        assert!(screen.contains("error_rate"), "{screen}");
        assert!(screen.contains("upstream unavailable"), "{screen}");
        s.snapshot.paused = true;
        s.view = View::Overview;
        assert!(draw(&s).contains("PAUSED"));
    }

    #[test]
    fn stale_connection_warning_renders_in_header_and_footer_and_clears() {
        let mut s = TuiState::new("https://api.example.com");
        s.connection_warning = Some("ObserveCluster disconnected".to_string());

        let mut terminal = Terminal::new(TestBackend::new(120, 26)).unwrap();
        terminal.draw(|f| render_frame(f, &s)).unwrap();
        let screen = buffer_to_string(terminal.backend());
        assert!(
            screen.contains("STALE (DISCONNECTED)"),
            "missing stale header badge:\n{screen}"
        );
        assert!(
            screen.contains("STALE: ObserveCluster disconnected"),
            "missing stale footer warning:\n{screen}"
        );

        s.connection_warning = None;
        terminal.draw(|f| render_frame(f, &s)).unwrap();
        let recovered = buffer_to_string(terminal.backend());
        assert!(
            !recovered.contains("STALE (DISCONNECTED)"),
            "stale header badge should clear on recovery:\n{recovered}"
        );
        assert!(
            recovered.contains("RUNNING"),
            "expected RUNNING after recovery:\n{recovered}"
        );
    }

    #[test]
    fn scroll_keys_update_clamp_and_ignore_overview_and_ctrl() {
        use loadbench_core::engine::{ErrorTailEntry, StepLatencySnapshot};

        let mut s = TuiState::new("t");
        s.snapshot.steps = (0..3)
            .map(|i| StepLatencySnapshot {
                scenario: "s".into(),
                step: format!("step-{i}"),
                ..Default::default()
            })
            .collect();
        s.workers = (0..2)
            .map(|i| TuiWorkerRow {
                worker_id: format!("w-{i}"),
                ..Default::default()
            })
            .collect();
        s.snapshot.recent_errors = (0..4)
            .map(|i| ErrorTailEntry {
                timestamp_ms: i,
                scenario: "s".into(),
                step: format!("err-{i}"),
                status: Some(500),
                error: format!("msg-{i}"),
            })
            .collect();

        // Overview: Up/Down/j/k are no-ops.
        assert_eq!(s.view, View::Overview);
        for ev in [key(KeyCode::Down), ch('j'), key(KeyCode::Up), ch('k')] {
            assert_eq!(s.handle_key(ev), None);
        }
        assert_eq!(s.scroll_offset(View::Overview), 0);
        assert_eq!(s.scroll_offset(View::Steps), 0);
        assert_eq!(s.scroll_offset(View::Workers), 0);
        assert_eq!(s.scroll_offset(View::Errors), 0);

        // Steps: Down / j increment, clamp at len - 1 (2), Up / k decrement, clamp at 0.
        s.view = View::Steps;
        assert_eq!(s.handle_key(key(KeyCode::Down)), None);
        assert_eq!(s.scroll_offset(View::Steps), 1);
        assert_eq!(s.handle_key(ch('j')), None);
        assert_eq!(s.scroll_offset(View::Steps), 2);
        assert_eq!(s.handle_key(ch('j')), None);
        assert_eq!(s.scroll_offset(View::Steps), 2);
        // Ctrl+j / Ctrl+k stay ignored.
        assert_eq!(
            s.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL)),
            None
        );
        assert_eq!(
            s.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::CONTROL)),
            None
        );
        assert_eq!(s.scroll_offset(View::Steps), 2);
        assert_eq!(s.handle_key(key(KeyCode::Up)), None);
        assert_eq!(s.scroll_offset(View::Steps), 1);
        assert_eq!(s.handle_key(ch('k')), None);
        assert_eq!(s.scroll_offset(View::Steps), 0);
        assert_eq!(s.handle_key(ch('k')), None);
        assert_eq!(s.scroll_offset(View::Steps), 0);

        // Workers & Errors maintain independent offsets.
        s.view = View::Workers;
        s.handle_key(ch('j'));
        s.handle_key(ch('j'));
        assert_eq!(s.scroll_offset(View::Workers), 1);

        s.view = View::Errors;
        s.handle_key(key(KeyCode::Down));
        s.handle_key(key(KeyCode::Down));
        assert_eq!(s.scroll_offset(View::Errors), 2);
        assert_eq!(s.scroll_offset(View::Steps), 0);
        assert_eq!(s.scroll_offset(View::Workers), 1);

        // Shrinking snapshot via update() clamps offsets (and empty clamps to 0).
        s.update(LiveMetricsSnapshot::default(), Duration::from_secs(1), 0.0);
        assert_eq!(s.scroll_offset(View::Steps), 0);
        assert_eq!(s.scroll_offset(View::Errors), 0);
        s.view = View::Steps;
        s.handle_key(ch('j'));
        assert_eq!(s.scroll_offset(View::Steps), 0);
    }

    #[test]
    fn test_backend_renders_scrolled_steps_workers_and_errors() {
        use loadbench_core::engine::{ErrorTailEntry, StepLatencySnapshot};

        let mut s = TuiState::new("t");
        s.snapshot.steps = (0..10)
            .map(|i| StepLatencySnapshot {
                scenario: "scn".into(),
                step: format!("step_{i:02}"),
                count: i as u64 + 1,
                ..Default::default()
            })
            .collect();
        s.workers = (0..10)
            .map(|i| TuiWorkerRow {
                worker_id: format!("worker_{i:02}"),
                state: "running".into(),
                rps: 10.0,
                active_vus: 1,
                last_heartbeat_ms: 5,
            })
            .collect();
        // recent_errors are rendered in reverse order (newest first), so entry 9 is top, 0 is bottom.
        s.snapshot.recent_errors = (0..10)
            .map(|i| ErrorTailEntry {
                timestamp_ms: i as u64,
                scenario: "scn".into(),
                step: format!("st_{i:02}"),
                status: Some(500),
                error: format!("err_msg_{i:02}"),
            })
            .collect();

        let draw = |state: &TuiState| {
            // Small height (15 rows) so only a handful of rows/lines fit in the body pane.
            let mut t = Terminal::new(TestBackend::new(100, 15)).unwrap();
            t.draw(|f| render_frame(f, state)).unwrap();
            buffer_to_string(t.backend())
        };

        // Steps view: initially shows step_00, not step_09; after scrolling down 5, hides step_00 and shows step_08.
        s.view = View::Steps;
        let top_steps = draw(&s);
        assert!(top_steps.contains("step_00"), "{top_steps}");
        assert!(!top_steps.contains("step_09"), "{top_steps}");
        for _ in 0..5 {
            s.handle_key(ch('j'));
        }
        let scrolled_steps = draw(&s);
        assert!(!scrolled_steps.contains("step_00"), "{scrolled_steps}");
        assert!(scrolled_steps.contains("step_05"), "{scrolled_steps}");
        assert!(scrolled_steps.contains("step_09"), "{scrolled_steps}");

        // Workers view: initially shows worker_00; after scrolling down 5, hides worker_00 and shows worker_09.
        s.view = View::Workers;
        let top_workers = draw(&s);
        assert!(top_workers.contains("worker_00"), "{top_workers}");
        assert!(!top_workers.contains("worker_09"), "{top_workers}");
        for _ in 0..5 {
            s.handle_key(key(KeyCode::Down));
        }
        let scrolled_workers = draw(&s);
        assert!(
            !scrolled_workers.contains("worker_00"),
            "{scrolled_workers}"
        );
        assert!(scrolled_workers.contains("worker_05"), "{scrolled_workers}");
        assert!(scrolled_workers.contains("worker_09"), "{scrolled_workers}");

        // Errors view: reversed order means err_msg_09 is line 0; scrolling down 5 hides err_msg_09 and reveals err_msg_04.
        s.view = View::Errors;
        let top_errors = draw(&s);
        assert!(top_errors.contains("err_msg_09"), "{top_errors}");
        assert!(!top_errors.contains("err_msg_00"), "{top_errors}");
        for _ in 0..5 {
            s.handle_key(ch('j'));
        }
        let scrolled_errors = draw(&s);
        assert!(!scrolled_errors.contains("err_msg_09"), "{scrolled_errors}");
        assert!(scrolled_errors.contains("err_msg_04"), "{scrolled_errors}");
    }
}
