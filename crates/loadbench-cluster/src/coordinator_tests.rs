use std::time::{Duration, Instant};

use loadbench_core::thresholds::AbortOnEvaluator;

use super::*;

#[test]
fn shard_workload_100_across_3_workers_conserves_totals() {
    let workload = ClusterWorkload {
        rate_per_sec: 100,
        vus: 10,
        max_in_flight: Some(50),
        max_rps: Some(100),
        connections: Some(5),
    };
    let workers = vec![
        "worker-c".to_string(),
        "worker-a".to_string(),
        "worker-b".to_string(),
    ];
    let slices = shard_workload(workload, &workers);
    assert_eq!(slices.len(), 3);
    assert_eq!(slices[0].worker_id, "worker-a");
    assert_eq!(slices[0].rate_per_sec, 34);
    assert_eq!(slices[1].rate_per_sec, 33);
    assert_eq!(slices[2].rate_per_sec, 33);
    assert_eq!(slices[0].connections, Some(2));
    assert_eq!(slices[1].connections, Some(2));
    assert_eq!(slices[2].connections, Some(1));

    assert_eq!(slices.iter().map(|s| s.rate_per_sec).sum::<u64>(), 100);
    assert_eq!(slices.iter().map(|s| s.vus).sum::<u64>(), 10);
    assert_eq!(
        slices.iter().map(|s| s.max_in_flight.unwrap()).sum::<u64>(),
        50
    );
    assert_eq!(slices.iter().map(|s| s.max_rps.unwrap()).sum::<u64>(), 100);
    assert_eq!(slices.iter().filter_map(|s| s.connections).sum::<u64>(), 5);
}

#[test]
fn rtt_probes_and_t_lead_with_saturating_subtraction() {
    let mut planner = CoordinatorClusterPlanner::new(
        ClusterWorkload {
            rate_per_sec: 100,
            vus: 9,
            max_in_flight: Some(30),
            max_rps: Some(100),
            connections: Some(9),
        },
        OnWorkerDrop::Rebalance,
    );
    for id in ["w1", "w2", "w3"] {
        planner.register_worker(id);
    }
    assert!(!planner.all_workers_rtt_ready());

    for rtt_ms in [18, 20, 22] {
        planner.record_rtt_probe("w1", Duration::from_millis(rtt_ms));
    }
    for rtt_ms in [90, 100, 110] {
        planner.record_rtt_probe("w2", Duration::from_millis(rtt_ms));
    }
    for rtt_ms in [1150, 1200, 1250] {
        planner.record_rtt_probe("w3", Duration::from_millis(rtt_ms));
    }
    assert!(planner.all_workers_rtt_ready());

    // Floor of 500ms applies when max_rtt = 120ms (120/2 + 100 = 160ms < 500ms).
    assert_eq!(
        compute_t_lead(Duration::from_millis(120)),
        Duration::from_millis(500)
    );
    // When max_rtt = 1200ms, T_lead = 1200/2 + 100 = 700ms.
    let schedule = planner.compute_start_schedule(10_000);
    assert_eq!(schedule.max_rtt, Duration::from_millis(1200));
    assert_eq!(schedule.t_lead, Duration::from_millis(700));
    assert_eq!(schedule.start_at_unix_ms, 10_700);
    assert_eq!(
        schedule.assignments["w1"].lead_delay,
        Duration::from_millis(690)
    );
    assert_eq!(
        schedule.assignments["w2"].lead_delay,
        Duration::from_millis(650)
    );
    assert_eq!(
        schedule.assignments["w3"].lead_delay,
        Duration::from_millis(100)
    );
}

#[test]
fn scale_rate_and_on_worker_drop_policies() {
    let mut planner_rebalance = CoordinatorClusterPlanner::new(
        ClusterWorkload {
            rate_per_sec: 100,
            vus: 12,
            max_in_flight: Some(60),
            max_rps: Some(100),
            connections: Some(12),
        },
        OnWorkerDrop::Rebalance,
    );
    for id in ["w1", "w2", "w3"] {
        planner_rebalance.register_worker(id);
    }
    let initial = planner_rebalance.compute_slices();
    assert_eq!(initial.iter().map(|s| s.rate_per_sec).sum::<u64>(), 100);

    let scaled = planner_rebalance.scale_rate(61);
    assert_eq!(scaled.iter().map(|s| s.rate_per_sec).sum::<u64>(), 61);

    match planner_rebalance.handle_worker_drop("w3") {
        WorkerDropAction::Rebalance { updated_slices } => {
            assert_eq!(updated_slices.len(), 2);
            assert_eq!(updated_slices[0].rate_per_sec, 31);
            assert_eq!(updated_slices[1].rate_per_sec, 30);
        }
        other => panic!("expected Rebalance, got {other:?}"),
    }

    let mut planner_continue =
        CoordinatorClusterPlanner::new(ClusterWorkload::default(), OnWorkerDrop::Continue);
    planner_continue.register_worker("w1");
    planner_continue.register_worker("w2");
    assert_eq!(
        planner_continue.handle_worker_drop("w2"),
        WorkerDropAction::Continue {
            remaining_workers: 1
        }
    );

    let mut planner_abort =
        CoordinatorClusterPlanner::new(ClusterWorkload::default(), OnWorkerDrop::Abort);
    planner_abort.register_worker("w1");
    assert!(matches!(
        planner_abort.handle_worker_drop("w1"),
        WorkerDropAction::Abort { .. }
    ));
}

#[test]
fn worker_local_abort_fallback_only_trips_when_partitioned() {
    let eval = AbortOnEvaluator::new(0.25, Duration::from_secs(10), 4);
    let mut fallback = WorkerLocalAbortFallback::new(Some(eval));
    let now = Instant::now();

    for _ in 0..5 {
        assert!(fallback.record_outcome(now, true).is_none());
    }
    assert!(!fallback.is_tripped());

    fallback.set_partitioned(true);
    let decision = fallback
        .record_outcome(now, true)
        .expect("should trip once partitioned");
    assert!(decision.tripped);
    assert!(fallback.is_tripped());
}

#[test]
fn shard_workload_connections_zero_slice_and_conservation() {
    let workload = ClusterWorkload {
        rate_per_sec: 2,
        vus: 2,
        max_in_flight: Some(2),
        max_rps: Some(2),
        connections: Some(2),
    };
    let workers = vec!["w1".to_string(), "w2".to_string(), "w3".to_string()];
    let slices = shard_workload(workload, &workers);
    assert_eq!(slices.len(), 3);
    assert_eq!(slices[0].connections, Some(1));
    assert_eq!(slices[1].connections, Some(1));
    assert_eq!(slices[2].connections, Some(0));
    assert_eq!(slices[2].vus, 0);
    assert_eq!(slices[2].rate_per_sec, 0);
    assert_eq!(slices[2].max_in_flight, Some(0));
    assert_eq!(slices[2].max_rps, Some(0));
    assert_eq!(slices.iter().filter_map(|s| s.connections).sum::<u64>(), 2);

    // ConstantArrivalRate with connections < W must conserve total cluster RPS across active workers.
    let arrival = ClusterWorkload {
        rate_per_sec: 90,
        vus: 0,
        max_in_flight: Some(90),
        max_rps: Some(90),
        connections: Some(2),
    };
    let arrival_slices = shard_workload(arrival, &workers);
    assert_eq!(arrival_slices[0].rate_per_sec, 45);
    assert_eq!(arrival_slices[1].rate_per_sec, 45);
    assert_eq!(arrival_slices[2].rate_per_sec, 0);
    assert_eq!(arrival_slices[2].connections, Some(0));
    assert_eq!(
        arrival_slices.iter().map(|s| s.rate_per_sec).sum::<u64>(),
        90
    );

    // Explicit connections: Some(0) suppresses all workers.
    let zero_conn = ClusterWorkload {
        rate_per_sec: 50,
        vus: 4,
        max_in_flight: Some(10),
        max_rps: Some(50),
        connections: Some(0),
    };
    let zero_slices = shard_workload(zero_conn, &workers);
    assert!(zero_slices.iter().all(|s| s.connections == Some(0)));
    assert!(zero_slices.iter().all(|s| s.vus == 0));
    assert!(zero_slices.iter().all(|s| s.rate_per_sec == 0));
    assert!(zero_slices.iter().all(|s| s.max_in_flight == Some(0)));
    assert!(zero_slices.iter().all(|s| s.max_rps == Some(0)));

    // connections: None shards across all W workers without capping connections.
    let uncapped = ClusterWorkload {
        rate_per_sec: 90,
        vus: 6,
        max_in_flight: Some(30),
        max_rps: Some(90),
        connections: None,
    };
    let uncapped_slices = shard_workload(uncapped, &workers);
    assert!(uncapped_slices.iter().all(|s| s.connections.is_none()));
    assert_eq!(
        uncapped_slices.iter().map(|s| s.rate_per_sec).sum::<u64>(),
        90
    );
    assert_eq!(uncapped_slices.iter().map(|s| s.vus).sum::<u64>(), 6);
}

#[test]
fn shard_workload_preserves_none_zero_and_sub_worker_ceilings() {
    let workers = vec!["w1".to_string(), "w2".to_string(), "w3".to_string()];

    // 1. Absent ceilings (`None`) remain `None` on every worker slice.
    let absent = ClusterWorkload {
        rate_per_sec: 10,
        vus: 6,
        max_in_flight: None,
        max_rps: None,
        connections: None,
    };
    let absent_slices = shard_workload(absent, &workers);
    assert!(absent_slices.iter().all(|s| s.max_in_flight.is_none()));
    assert!(absent_slices.iter().all(|s| s.max_rps.is_none()));

    // 2. Explicit zero ceilings (`Some(0)`) remain `Some(0)` on every worker slice.
    let zero = ClusterWorkload {
        rate_per_sec: 10,
        vus: 6,
        max_in_flight: Some(0),
        max_rps: Some(0),
        connections: None,
    };
    let zero_slices = shard_workload(zero, &workers);
    assert!(zero_slices.iter().all(|s| s.max_in_flight == Some(0)));
    assert!(zero_slices.iter().all(|s| s.max_rps == Some(0)));

    // 3. Positive ceilings smaller than worker_count (`n < W`) yield `Some(0)` remainder
    //    slices and conserve the total sum exactly.
    let sub_worker = ClusterWorkload {
        rate_per_sec: 10,
        vus: 6,
        max_in_flight: Some(1),
        max_rps: Some(2),
        connections: None,
    };
    let sub_slices = shard_workload(sub_worker, &workers);
    assert_eq!(sub_slices[0].max_in_flight, Some(1));
    assert_eq!(sub_slices[1].max_in_flight, Some(0));
    assert_eq!(sub_slices[2].max_in_flight, Some(0));
    assert_eq!(
        sub_slices
            .iter()
            .map(|s| s.max_in_flight.unwrap())
            .sum::<u64>(),
        1
    );

    assert_eq!(sub_slices[0].max_rps, Some(1));
    assert_eq!(sub_slices[1].max_rps, Some(1));
    assert_eq!(sub_slices[2].max_rps, Some(0));
    assert_eq!(
        sub_slices.iter().map(|s| s.max_rps.unwrap()).sum::<u64>(),
        2
    );
}

#[test]
fn compute_worker_phase_allocations_conserves_exact_sums_across_all_phase_types() {
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    let yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
phases:
  - name: "warmup"
    executor: "constant-vus"
    vus: 2
    max_in_flight: 5
    duration: "1s"
  - name: "ramp-vus"
    executor: "ramping-vus"
    start_vus: 1
    end_vus: 7
    duration: "2s"
  - name: "steady-rps"
    executor: "constant-arrival-rate"
    rate: 11
    max_in_flight: 14
    duration: "2s"
  - name: "ramp-rps"
    executor: "ramping-arrival-rate"
    start_rate: 5
    end_rate: 23
    duration: "2s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let workers = vec![
        "w-c".to_string(),
        "w-a".to_string(),
        "w-b".to_string(),
        "w-d".to_string(),
    ];
    let slices = shard_workload(
        ClusterWorkload {
            rate_per_sec: 23,
            vus: 7,
            max_in_flight: Some(14),
            max_rps: None,
            connections: None,
        },
        &workers,
    );
    let allocs = compute_worker_phase_allocations(&spec, &slices);
    assert_eq!(allocs.len(), 4);
    for w in &workers {
        assert_eq!(allocs[w].len(), 4);
    }

    // Phase 0: constant-vus (vus=2, max_in_flight=5 across 4 workers -> [1,1,0,0] and [2,1,1,1])
    assert_eq!(
        workers
            .iter()
            .map(|w| allocs[w][0].vus.unwrap())
            .sum::<u64>(),
        2
    );
    assert_eq!(allocs["w-a"][0].vus, Some(1));
    assert_eq!(allocs["w-b"][0].vus, Some(1));
    assert_eq!(allocs["w-c"][0].vus, Some(0));
    assert_eq!(allocs["w-d"][0].vus, Some(0));
    assert_eq!(
        workers
            .iter()
            .map(|w| allocs[w][0].max_in_flight.unwrap())
            .sum::<u64>(),
        5
    );

    // Phase 1: ramping-vus (start_vus=1, end_vus=7)
    assert_eq!(
        workers
            .iter()
            .map(|w| allocs[w][1].start_vus.unwrap())
            .sum::<u64>(),
        1
    );
    assert_eq!(
        workers
            .iter()
            .map(|w| allocs[w][1].end_vus.unwrap())
            .sum::<u64>(),
        7
    );

    // Phase 2: constant-arrival-rate (rate=11, max_in_flight=14)
    assert_eq!(
        workers
            .iter()
            .map(|w| allocs[w][2].rate.unwrap())
            .sum::<u64>(),
        11
    );
    assert_eq!(
        workers
            .iter()
            .map(|w| allocs[w][2].max_in_flight.unwrap())
            .sum::<u64>(),
        14
    );

    // Phase 3: ramping-arrival-rate (start_rate=5, end_rate=23)
    assert_eq!(
        workers
            .iter()
            .map(|w| allocs[w][3].start_rate.unwrap())
            .sum::<u64>(),
        5
    );
    assert_eq!(
        workers
            .iter()
            .map(|w| allocs[w][3].end_rate.unwrap())
            .sum::<u64>(),
        23
    );

    // With connections < W (e.g. connections = 2 across 4 workers), surplus workers get 0
    // and active workers conserve the exact phase totals.
    let conn_slices = shard_workload(
        ClusterWorkload {
            rate_per_sec: 23,
            vus: 7,
            max_in_flight: Some(14),
            max_rps: None,
            connections: Some(2),
        },
        &workers,
    );
    let conn_allocs = compute_worker_phase_allocations(&spec, &conn_slices);
    assert_eq!(conn_allocs["w-c"][2].rate, Some(0));
    assert_eq!(conn_allocs["w-d"][2].rate, Some(0));
    assert_eq!(
        workers
            .iter()
            .map(|w| conn_allocs[w][2].rate.unwrap())
            .sum::<u64>(),
        11
    );
}

#[test]
fn global_abort_on_evaluates_metrics_delta_atomically() {
    let mut planner =
        CoordinatorClusterPlanner::new(ClusterWorkload::default(), OnWorkerDrop::Continue);
    planner.set_abort_on(AbortOnEvaluator::new(0.20, Duration::from_secs(60), 20));
    let now = Instant::now();

    let initial = planner
        .evaluate_global_abort_on(now, 20, 3)
        .expect("abort_on configured");
    assert!(!initial.tripped);
    assert!((initial.error_rate - 0.15).abs() < 1e-9);

    let decision = planner
        .evaluate_global_abort_on(now + Duration::from_millis(1), 6, 2)
        .expect("abort_on configured");
    assert_eq!(decision.sample_count, 26);
    assert_eq!(decision.error_count, 5);
    assert!((decision.error_rate - (5.0 / 26.0)).abs() < 1e-9);
    assert!(
        !decision.tripped,
        "aggregated deltas have no per-request ordering; fabricated errors-first ordering must not trip abort_on"
    );
}
