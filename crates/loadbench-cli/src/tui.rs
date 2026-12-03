use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use loadbench_core::engine::{LiveMetricsSnapshot, RunSummary, ScenarioRunner};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Sparkline, Table};
use ratatui::{Frame, Terminal};

const TICK_INTERVAL: Duration = Duration::from_millis(200);
const RPS_HISTORY_CAP: usize = 60;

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
        self.snapshot = snapshot;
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
#[allow(dead_code)] // M8 stub: wired by B9.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ControlAction {
    SetRate { rps: f64 },
    Pause,
    Resume,
    Stop,
    ForceStop,
}

/// Result of applying a [`ControlAction`].
#[allow(dead_code)] // M8 stub: wired by B9.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ControlOutcome {
    pub applied_rps: Option<f64>,
    pub clamped: bool,
    pub message: String,
}

/// One worker row in the cluster TUI view.
#[allow(dead_code)] // M8 stub: wired by B9.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TuiWorkerRow {
    pub worker_id: String,
    pub state: String,
    pub rps: f64,
    pub active_vus: u64,
    pub last_heartbeat_ms: u64,
}

/// Source of live metrics and sink for control actions (local runner or cluster attach).
#[allow(dead_code)] // M8 stub: wired by B9.
pub trait TuiController: Send + Sync {
    fn label(&self) -> String;
    fn snapshot(&self) -> LiveMetricsSnapshot;
    fn workers(&self) -> Vec<TuiWorkerRow> {
        Vec::new()
    }
    /// Synchronous; the cluster implementation queues to an mpsc task.
    fn apply(&self, action: ControlAction) -> Result<ControlOutcome, String>;
}

/// [`TuiController`] backed by an in-process [`ScenarioRunner`].
#[allow(dead_code)] // M8 stub: wired by B9.
pub struct LocalRunnerController {
    runner: Arc<ScenarioRunner>,
    label: String,
}

#[allow(dead_code)] // M8 stub: wired by B9.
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
        }
    }
}

/// Interactive controlled TUI loop until `finished` flips to `true` or the user quits.
#[allow(dead_code)] // M8 stub: wired by B9.
pub async fn run_controlled_tui(
    controller: Arc<dyn TuiController>,
    finished: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let _ = (controller, finished);
    todo!("M8 B9: run_controlled_tui")
}

/// Render a single frame of the live loadbench TUI.
pub fn render_frame(frame: &mut Frame<'_>, state: &TuiState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(6),
            Constraint::Min(8),
            Constraint::Length(5),
        ])
        .split(frame.area());

    render_header(frame, root[0], state);
    render_throughput(frame, root[1], state);
    render_middle(frame, root[2], state);
    render_health(frame, root[3], state);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let (status_label, status_color) = if state.snapshot.aborted_by_circuit_breaker {
        ("ABORTED (CIRCUIT BREAKER)", Color::Red)
    } else if state.snapshot.aborted_by_sigint {
        ("STOPPING (SIGINT)", Color::Yellow)
    } else if state.finished {
        ("COMPLETED", Color::Green)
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
        Span::raw("  |  [q / Ctrl-C: stop]"),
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
pub async fn run_with_tui(
    runner: Arc<ScenarioRunner>,
    target: String,
) -> Result<RunSummary, crate::commands::run::RunOutcomeError> {
    if !is_interactive_tty() {
        return runner
            .run(true)
            .await
            .map_err(crate::commands::run::RunOutcomeError::Runner);
    }

    let mut terminal = match TerminalGuard::enter() {
        Ok(t) => t,
        Err(_) => {
            return runner
                .run(true)
                .await
                .map_err(crate::commands::run::RunOutcomeError::Runner);
        }
    };
    let _guard = TerminalGuard;

    let run_runner = Arc::clone(&runner);
    let mut run_handle = tokio::spawn(async move { run_runner.run(false).await });

    let mut state = TuiState::new(target);
    let start = Instant::now();
    let mut last_tick = Instant::now();
    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            res = &mut run_handle => {
                state.finished = true;
                let elapsed = start.elapsed();
                state.update(runner.live_metrics(), elapsed, 0.0);
                let _ = terminal.draw(|f| render_frame(f, &state));
                break match res {
                    Ok(inner) => inner.map_err(crate::commands::run::RunOutcomeError::Runner),
                    Err(join_err) => Err(crate::commands::run::RunOutcomeError::Other(join_err.to_string())),
                };
            }
            _ = ticker.tick() => {
                let now = Instant::now();
                let actual_dt = now.duration_since(last_tick);
                let lag_ms = actual_dt
                    .saturating_sub(TICK_INTERVAL)
                    .as_secs_f64()
                    * 1000.0;
                last_tick = now;

                while event::poll(Duration::ZERO).unwrap_or(false) {
                    if let Ok(Event::Key(key)) = event::read()
                        && key.kind == KeyEventKind::Press
                    {
                        let is_quit = key.code == KeyCode::Char('q')
                            || (key.code == KeyCode::Char('c')
                                && key.modifiers.contains(KeyModifiers::CONTROL));
                        if is_quit {
                            let sig = runner.shutdown_signal();
                            if sig.stage() == 0 {
                                sig.trigger_graceful_stop();
                            } else {
                                sig.trigger_hard_stop();
                            }
                        }
                    }
                }

                state.update(runner.live_metrics(), start.elapsed(), lag_ms);
                let _ = terminal.draw(|f| render_frame(f, &state));
            }
        }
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
}
