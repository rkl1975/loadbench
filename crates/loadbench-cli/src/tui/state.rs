use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use loadbench_core::engine::LiveMetricsSnapshot;

use super::{ControlAction, ControlOutcome, TuiWorkerRow};

const RPS_HISTORY_CAP: usize = 60;
const FORCE_STOP_WINDOW: Duration = Duration::from_secs(2);
const RATE_STEP_FRACTION: f64 = 0.10;
const MIN_RATE_STEP_RPS: f64 = 1.0;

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
    pub(in crate::tui) requested_rps: Option<f64>,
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

    pub(super) fn clamp_scrolls(&mut self) {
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

    /// `q`: operator stop, graceful first, hard when a stop is already in flight.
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

    pub(super) fn title(self) -> &'static str {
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
