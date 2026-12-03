use loadbench_cluster::pb;
use loadbench_operator::crd::{LoadTestPhase, LoadTestStatus};
use loadbench_operator::status::status_from_event;

fn ev(status: &str, paused: bool) -> pb::ClusterLiveEvent {
    pb::ClusterLiveEvent {
        run_id: "run-1".to_string(),
        timestamp_unix_ms: 1_700_000_000_000,
        status: status.to_string(),
        http_reqs_total: 1000,
        http_req_failed: 10,
        error_rate: 0.01,
        rps: 250.5,
        p95_ms: 12.5,
        p99_ms: 30.0,
        paused,
        workers: vec![pb::WorkerLiveStatus::default(); 3],
        ..Default::default()
    }
}

#[test]
fn phase_mapping_table() {
    let cases = [
        ("pending", false, LoadTestPhase::Provisioning),
        ("running", false, LoadTestPhase::Running),
        ("running", true, LoadTestPhase::Paused),
        ("paused", true, LoadTestPhase::Paused),
        ("stopping", false, LoadTestPhase::Running),
        ("finished", false, LoadTestPhase::Succeeded),
        ("aborted", false, LoadTestPhase::Failed),
    ];
    for (status, paused, want) in cases {
        let got = status_from_event(&ev(status, paused), &LoadTestStatus::default());
        assert_eq!(got.phase, want, "status={status} paused={paused}");
    }
}

#[test]
fn unknown_status_keeps_previous_phase() {
    let prev = LoadTestStatus {
        phase: LoadTestPhase::Running,
        ..Default::default()
    };
    assert_eq!(
        status_from_event(&ev("weird", false), &prev).phase,
        LoadTestPhase::Running
    );
}

#[test]
fn totals_quantiles_and_observed_time_are_copied() {
    let prev = LoadTestStatus {
        observed_generation: Some(4),
        ..Default::default()
    };
    let s = status_from_event(&ev("running", false), &prev);
    assert_eq!(s.run_id.as_deref(), Some("run-1"));
    assert_eq!(s.observed_generation, Some(4));
    assert_eq!(s.ready_workers, 3);
    assert_eq!(s.http_reqs_total, 1000);
    assert_eq!(s.http_req_failed, 10);
    assert!((s.error_rate - 0.01).abs() < f64::EPSILON);
    assert!((s.rps - 250.5).abs() < f64::EPSILON);
    assert!((s.p95_ms - 12.5).abs() < f64::EPSILON);
    assert!((s.p99_ms - 30.0).abs() < f64::EPSILON);
    assert_eq!(s.last_observed_unix_ms, 1_700_000_000_000);
    assert!(!s.paused);
}

#[test]
fn paused_flag_and_abort_reason() {
    let mut e = ev("aborted", false);
    e.abort_reason = "breaker tripped".to_string();
    let s = status_from_event(&e, &LoadTestStatus::default());
    assert_eq!(s.message.as_deref(), Some("breaker tripped"));
    assert!(status_from_event(&ev("paused", true), &LoadTestStatus::default()).paused);
}
