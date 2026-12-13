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
