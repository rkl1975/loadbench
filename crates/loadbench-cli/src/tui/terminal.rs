use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use loadbench_core::engine::{RunSummary, ScenarioRunner};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::watch;

use super::{
    LocalRunnerController, TuiController, TuiState, render_frame, sync_controller_feedback,
};

const TICK_INTERVAL: Duration = Duration::from_millis(200);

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
/// `sigint` latch observes (e.g. an external `kill -INT`) is forwarded to the runner for the
/// whole run (during the TUI and after it closes), and the Ctrl+C key does the same through
/// [`ControlAction::Interrupt`](super::ControlAction::Interrupt), so both exit `130`.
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
