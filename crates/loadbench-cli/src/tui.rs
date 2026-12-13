use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use loadbench_core::engine::{LiveMetricsSnapshot, RunSummary, ScenarioRunner};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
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

#[cfg(feature = "cluster")]
mod cluster_controller;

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

mod render;
pub use render::render_frame;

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
) -> Result<RunSummary, crate::commands::common::RunOutcomeError> {
    let forwarder = sigint.forward_to(Arc::clone(runner.shutdown_signal()));
    if !is_interactive_tty() {
        // No TUI: still `run(false)` + the latch's forwarder, so no SIGINT is missed or
        // counted twice.
        return runner
            .run(false)
            .await
            .map_err(crate::commands::common::RunOutcomeError::Runner);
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
        Ok(inner) => inner.map_err(crate::commands::common::RunOutcomeError::Runner),
        Err(join_err) => Err(crate::commands::common::RunOutcomeError::Other(
            join_err.to_string(),
        )),
    }
}

#[cfg(test)]
#[path = "tui_tests.rs"]
mod tests;
