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
