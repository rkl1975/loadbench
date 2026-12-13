use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Sparkline, Table, TableState};

use super::{TuiState, View};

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
