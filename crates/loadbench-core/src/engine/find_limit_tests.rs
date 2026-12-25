use std::time::Duration;

use super::*;
use crate::config::{ExecutorKind, Spec};
use crate::engine::runner::DetailedRunSummary;

/// Synthetic target: M/D/c-like hockey stick with capacity `capacity` rps. Below capacity p99
/// is `base_ms`; above it p99 grows linearly with the overload. A virtual clock advances by
/// the nominal probe time plus `overhead` per probe and by each cooldown.
struct Synthetic {
    capacity: f64,
    base_ms: f64,
    slo_ms: f64,
    /// Rate above which the generator saturates (dispatch lag 200 ms).
    generator_limit: f64,
    overhead: Duration,
    now: Duration,
    requests: Vec<ProbeRequest>,
    cooldowns: Vec<Duration>,
    fail_at_call: Option<usize>,
    abort_at_call: Option<usize>,
    interrupt_cooldown: bool,
    p99_fn: Option<fn(f64) -> f64>,
}

impl Synthetic {
    fn new(capacity: f64) -> Self {
        Self {
            capacity,
            base_ms: 20.0,
            slo_ms: 100.0,
            generator_limit: f64::INFINITY,
            overhead: Duration::from_millis(200),
            now: Duration::ZERO,
            requests: Vec::new(),
            cooldowns: Vec::new(),
            fail_at_call: None,
            abort_at_call: None,
            interrupt_cooldown: false,
            p99_fn: None,
        }
    }

    fn p99(&self, rate: f64) -> f64 {
        if let Some(f) = self.p99_fn {
            f(rate)
        } else if rate <= self.capacity {
            self.base_ms * (1.0 + 0.2 * rate / self.capacity)
        } else {
            self.base_ms * 1.2 + (rate - self.capacity) * 20.0
        }
    }
}

impl ProbeExecutor for Synthetic {
    type Error = String;

    async fn run_probe(&mut self, request: &ProbeRequest) -> Result<ProbeObservation, String> {
        let call = self.requests.len();
        self.requests.push(request.clone());
        if self.fail_at_call == Some(call) {
            return Err("synthetic runner failure".into());
        }
        let rate = request.target_rps as f64;
        let p99 = self.p99(rate);
        let took = request.warmup + request.step_duration + self.overhead;
        self.now += took;
        let lag = if rate > self.generator_limit {
            200.0
        } else {
            1.0
        };
        let slo_ok = p99 < self.slo_ms;
        let achieved_rps = rate.min(self.capacity);
        let measured_requests = (achieved_rps * request.step_duration.as_secs_f64()) as u64;
        Ok(ProbeObservation {
            achieved_rps,
            p99_ms: p99,
            error_rate: 0.0,
            scheduled_iterations: (rate * request.step_duration.as_secs_f64()) as u64,
            dropped_iterations: 0,
            dispatch_lag_p99_ms: lag,
            elapsed: took,
            measured_requests: measured_requests.max(u64::from(achieved_rps > 0.0)),
            thresholds_passed: slo_ok,
            threshold_failures: if slo_ok {
                Vec::new()
            } else {
                vec!["http_req_duration{quantile:p99} < 100ms".into()]
            },
            aborted: self.abort_at_call == Some(call),
        })
    }

    async fn cooldown(&mut self, pause: Duration) -> bool {
        self.cooldowns.push(pause);
        self.now += pause;
        !self.interrupt_cooldown
    }

    fn elapsed(&self) -> Duration {
        self.now
    }
}

fn cfg() -> FindLimitConfig {
    FindLimitConfig {
        start_rate: 10,
        max_rate: 10_000,
        step_duration: Duration::from_secs(5),
        warmup: Duration::ZERO,
        cooldown: Duration::from_secs(1),
        precision: 0.05,
        max_probes: 50,
        max_total_duration: Duration::from_secs(3_600),
        probe_overhead: Duration::from_millis(500),
        ..FindLimitConfig::default()
    }
}

fn run(config: &FindLimitConfig, exec: &mut Synthetic) -> FindLimitOutcome {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(run_find_limit(config, exec))
        .unwrap()
}

#[test]
fn ramp_doubles_then_goes_additive_once_latency_inflates() {
    assert_eq!(ramp_next_rate(10, 2.0, None), 20);
    assert_eq!(ramp_next_rate(1, 1.1, None), 2);
    assert_eq!(ramp_next_rate(200, 2.0, Some(50)), 250);

    // Knee-free synthetic: p99 rises sharply above 300 rps, SLO 100 ms fails above ~304.
    let mut exec = Synthetic::new(300.0);
    exec.base_ms = 10.0;
    let out = run(&cfg(), &mut exec);
    let rates: Vec<u64> = out.probes.iter().map(|p| p.target_rps).collect();
    // 10 → 20 → 40 → 80 → 160 → 320 (fails). p99 never inflated 1.5× below capacity.
    assert_eq!(&rates[..6], &[10, 20, 40, 80, 160, 320]);

    // With a lax SLO the ramp passes beyond capacity, where p99 inflates.
    let mut exec = Synthetic::new(300.0);
    exec.base_ms = 10.0;
    exec.slo_ms = 1_000.0; // SLO only fails far beyond capacity
    let out = run(&cfg(), &mut exec);
    // Above capacity p99 inflates past 1.5× baseline at 320 (p99 = 12 + 400): ramp turns
    // additive with step ceil(0.25 × 320) = 80 → 400.
    let rates: Vec<u64> = out.probes.iter().map(|p| p.target_rps).collect();
    assert_eq!(&rates[..7], &[10, 20, 40, 80, 160, 320, 400]);
}

#[test]
fn sub_millisecond_latency_noise_does_not_switch_ramp_to_additive() {
    let mut exec = Synthetic::new(10_000.0);
    // p99 grows 0.3 → 2.0 ms (6.7× the baseline) but by less than the 5 ms floor.
    exec.p99_fn = Some(|rate| 0.3 + rate / 100.0);
    let mut config = cfg();
    config.max_rate = 160;
    let out = run(&config, &mut exec);
    let rates: Vec<u64> = out.probes.iter().map(|p| p.target_rps).collect();
    assert_eq!(rates, vec![10, 20, 40, 80, 160]);
    assert_eq!(out.stop_reason, FindLimitStopReason::SearchCeiling);
}

#[test]
fn bisection_converges_within_precision_of_true_capacity() {
    let mut exec = Synthetic::new(200.0);
    let config = cfg();
    let out = run(&config, &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::Converged);
    let lo = out.max_sustainable_rps.unwrap();
    let hi = out.first_failing_rps.unwrap();
    assert!(is_converged(lo, hi, config.precision), "{lo}..{hi}");
    // SLO of 100 ms is crossed at capacity + (100-24)/20 = 203.8 rps.
    assert!((195..=204).contains(&lo), "lo={lo}");
    assert!(hi > lo);
    assert_eq!(out.bottleneck, Some(FailureClass::TargetSlo));
    let best = &out.probes[out.best_probe.unwrap()];
    assert_eq!(best.target_rps, lo);
    assert!(best.verdict.passed);
    // Cooldown precedes every probe except the first.
    assert_eq!(exec.cooldowns.len(), out.probes.len() - 1);
    assert!(exec.cooldowns.iter().all(|c| *c == config.cooldown));
    // Bisection probes stay strictly inside the bracket.
    for w in out.probes.windows(2) {
        assert_ne!(w[0].target_rps, w[1].target_rps);
    }
}

#[test]
fn convergence_rule_is_relative_with_integer_floor() {
    assert!(is_converged(200, 210, 0.05));
    assert!(!is_converged(200, 211, 0.05));
    assert!(is_converged(5, 6, 0.05));
    assert!(!is_converged(5, 7, 0.05));
}

#[test]
fn failed_at_start_stops_after_one_probe() {
    let mut exec = Synthetic::new(5.0);
    let mut config = cfg();
    config.start_rate = 100;
    let out = run(&config, &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::FailedAtStart);
    assert_eq!(out.probes.len(), 1);
    assert_eq!(out.max_sustainable_rps, None);
    assert_eq!(out.bottleneck, Some(FailureClass::TargetSlo));
}

#[test]
fn generator_only_failure_classifies_as_generator_saturation() {
    let mut exec = Synthetic::new(10_000.0);
    exec.generator_limit = 150.0;
    let out = run(&cfg(), &mut exec);
    assert_eq!(out.bottleneck, Some(FailureClass::GeneratorSaturation));
    assert_eq!(out.stop_reason, FindLimitStopReason::Converged);
    let lo = out.max_sustainable_rps.unwrap();
    assert!((143..=150).contains(&lo), "lo={lo}");
    let failing = out.probes.iter().find(|p| !p.verdict.passed).unwrap();
    assert!(failing.verdict.generator_failed && !failing.verdict.slo_failed);
}

#[test]
fn policy_ceiling_clamps_every_probe_and_stops() {
    let mut exec = Synthetic::new(10_000.0);
    let mut config = cfg();
    config.policy_max_rps = Some(150);
    config.start_rate = 10;
    let out = run(&config, &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::PolicyCeiling);
    assert!(exec.requests.iter().all(|r| r.target_rps <= 150));
    assert_eq!(out.probes.last().unwrap().target_rps, 150);
    assert_eq!(out.max_sustainable_rps, Some(150));
    assert_eq!(out.rate_ceiling, 150);
    assert_eq!(out.bottleneck, None);

    // A start rate above the policy ceiling is clamped too.
    let mut exec = Synthetic::new(10_000.0);
    config.start_rate = 5_000;
    let out = run(&config, &mut exec);
    assert_eq!(exec.requests[0].target_rps, 150);
    assert_eq!(out.stop_reason, FindLimitStopReason::PolicyCeiling);
    assert_eq!(out.probes.len(), 1);
}

#[test]
fn search_ceiling_stops_when_max_rate_passes() {
    let mut exec = Synthetic::new(10_000.0);
    let mut config = cfg();
    config.max_rate = 100;
    config.policy_max_rps = Some(500);
    let out = run(&config, &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::SearchCeiling);
    assert!(exec.requests.iter().all(|r| r.target_rps <= 100));
    assert_eq!(out.max_sustainable_rps, Some(100));
}

#[test]
fn policy_ceiling_clamps_bisection_and_failing_probes() {
    let mut exec = Synthetic::new(100.0);
    let mut config = cfg();
    config.policy_max_rps = Some(130);
    let out = run(&config, &mut exec);
    assert!(exec.requests.iter().all(|r| r.target_rps <= 130));
    assert_eq!(out.stop_reason, FindLimitStopReason::Converged);
}

#[test]
fn max_probes_caps_probe_count() {
    let mut exec = Synthetic::new(200.0);
    let mut config = cfg();
    config.max_probes = 4;
    let out = run(&config, &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::MaxProbes);
    assert_eq!(out.probes.len(), 4);
    assert_eq!(exec.requests.len(), 4);
    assert_eq!(out.max_sustainable_rps, Some(80));
    assert_eq!(out.bottleneck, None);
}

#[test]
fn max_duration_never_starts_a_probe_that_would_overrun() {
    let mut exec = Synthetic::new(200.0);
    let mut config = cfg();
    // Each probe costs 5 s + 0.2 s actual overhead (+1 s cooldown); budget 20 s.
    config.max_total_duration = Duration::from_secs(20);
    let out = run(&config, &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::MaxDuration);
    assert!(exec.now <= Duration::from_secs(20), "now={:?}", exec.now);
    // 5.2 + (1 + 5.2) × 2 = 17.6; a 4th would need 17.6 + 1 + 5.5 > 20.
    // (Estimate uses the 0.5 s configured overhead floor.)
    assert_eq!(out.probes.len(), 3);
    for r in &exec.requests {
        assert!(r.deadline <= Duration::from_secs(20));
    }

    // The operator max_duration narrows a larger --max-total-duration.
    let mut exec = Synthetic::new(200.0);
    config.max_total_duration = Duration::from_secs(3_600);
    config.policy_max_duration = Some(Duration::from_secs(11));
    let out = run(&config, &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::MaxDuration);
    assert!(exec.now <= Duration::from_secs(11));
    assert_eq!(out.probes.len(), 1);
}

#[test]
fn observed_overrun_grows_the_budget_estimate() {
    let mut exec = Synthetic::new(200.0);
    exec.overhead = Duration::from_secs(3);
    let mut config = cfg();
    config.max_total_duration = Duration::from_secs(25);
    let out = run(&config, &mut exec);
    // Probe 1: 8 s. Then estimate = 5 + 3 = 8 (+1 cooldown): 8 + 9 = 17, 17 + 9 = 26 > 25.
    assert_eq!(out.probes.len(), 2);
    assert!(exec.now <= Duration::from_secs(25));
    assert_eq!(out.stop_reason, FindLimitStopReason::MaxDuration);
}

#[test]
fn probe_overrunning_budget_is_truncated_and_excluded() {
    let mut exec = Synthetic::new(200.0);
    exec.overhead = Duration::from_secs(4);
    let mut config = cfg();
    config.max_total_duration = Duration::from_secs(8);
    config.probe_overhead = Duration::from_millis(500);
    let out = run(&config, &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::MaxDuration);
    assert_eq!(out.probes.len(), 1);
    assert!(out.probes[0].truncated);
    assert!(!out.probes[0].verdict.passed);
    assert_eq!(out.max_sustainable_rps, None);
}

#[test]
fn aborted_probe_or_cooldown_stops_with_aborted() {
    let mut exec = Synthetic::new(200.0);
    exec.abort_at_call = Some(2);
    let out = run(&cfg(), &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::Aborted);
    assert_eq!(out.probes.len(), 3);
    assert_eq!(out.max_sustainable_rps, Some(20));

    let mut exec = Synthetic::new(200.0);
    exec.interrupt_cooldown = true;
    let out = run(&cfg(), &mut exec);
    assert_eq!(out.stop_reason, FindLimitStopReason::Aborted);
    assert_eq!(out.probes.len(), 1);
}

#[test]
fn executor_error_is_propagated_with_partial_probes() {
    let mut exec = Synthetic::new(200.0);
    exec.fail_at_call = Some(1);
    let err = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(run_find_limit(&cfg(), &mut exec))
        .unwrap_err();
    match err {
        FindLimitError::Probe { error, probes } => {
            assert_eq!(error, "synthetic runner failure");
            assert_eq!(probes.len(), 1);
        }
        other => panic!("unexpected {other}"),
    }
}

#[test]
fn invalid_configs_are_rejected_before_any_probe() {
    let bad = [
        FindLimitConfig {
            start_rate: 0,
            ..cfg()
        },
        FindLimitConfig {
            start_rate: 20,
            max_rate: 10,
            ..cfg()
        },
        FindLimitConfig {
            precision: 0.0,
            ..cfg()
        },
        FindLimitConfig {
            precision: 1.5,
            ..cfg()
        },
        FindLimitConfig {
            max_probes: 0,
            ..cfg()
        },
        FindLimitConfig {
            policy_max_rps: Some(0),
            ..cfg()
        },
        FindLimitConfig {
            step_duration: Duration::ZERO,
            ..cfg()
        },
        FindLimitConfig {
            max_total_duration: Duration::from_secs(5),
            ..cfg()
        },
    ];
    for config in bad {
        let mut exec = Synthetic::new(200.0);
        let err = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(run_find_limit(&config, &mut exec))
            .unwrap_err();
        assert!(matches!(err, FindLimitError::Config(_)), "{config:?}");
        assert!(exec.requests.is_empty());
    }
}

#[test]
fn evaluate_probe_applies_adr_generator_gate() {
    let gate = GeneratorHealthGate::default();
    let ok = ProbeObservation {
        scheduled_iterations: 1_000,
        dropped_iterations: 10,
        dispatch_lag_p99_ms: 50.0,
        thresholds_passed: true,
        ..ProbeObservation::default()
    };
    assert!(
        evaluate_probe(&ok, &gate).passed,
        "exactly 1% / 50 ms passes"
    );

    let dropped = ProbeObservation {
        dropped_iterations: 11,
        ..ok.clone()
    };
    let v = evaluate_probe(&dropped, &gate);
    assert!(!v.passed && v.generator_failed && !v.slo_failed);

    let lag = ProbeObservation {
        dispatch_lag_p99_ms: 50.1,
        ..ok.clone()
    };
    assert!(evaluate_probe(&lag, &gate).generator_failed);

    let slo = ProbeObservation {
        thresholds_passed: false,
        threshold_failures: vec!["error_rate < 1%".into()],
        ..ok.clone()
    };
    let v = evaluate_probe(&slo, &gate);
    assert!(!v.passed && v.slo_failed && !v.generator_failed);
    assert!(v.reasons[0].contains("error_rate < 1%"));
}

#[test]
fn probe_spec_replaces_phases_with_warmup_and_measured_step() {
    let base: Spec = crate::config::validate_str_with_env(
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:1\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nthresholds:\n  - \"error_rate < 1%\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
        &crate::config::ProcessEnv,
        crate::config::EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();
    let spec = probe_spec(
        &base,
        123,
        Duration::from_millis(1_500),
        Duration::from_secs(3),
    );
    assert_eq!(spec.phases.len(), 2);
    assert!(!spec.phases[0].record_metrics);
    assert_eq!(spec.phases[0].duration, "1500ms");
    assert!(spec.phases[1].record_metrics);
    assert_eq!(spec.phases[1].duration, "3000ms");
    for p in &spec.phases {
        assert_eq!(p.executor, ExecutorKind::ConstantArrivalRate);
        assert_eq!(p.rate, Some(123));
    }
    assert_eq!(spec.thresholds, base.thresholds);
    let no_warmup = probe_spec(&base, 7, Duration::ZERO, Duration::from_secs(1));
    assert_eq!(no_warmup.phases.len(), 1);
}

#[test]
fn zero_measured_load_and_low_achieved_rate_fail_without_promoting_lo() {
    struct FixedObsExecutor {
        obs: ProbeObservation,
    }
    impl ProbeExecutor for FixedObsExecutor {
        type Error = std::convert::Infallible;
        async fn run_probe(
            &mut self,
            _request: &ProbeRequest,
        ) -> Result<ProbeObservation, Self::Error> {
            Ok(self.obs.clone())
        }
        async fn cooldown(&mut self, _pause: Duration) -> bool {
            true
        }
        fn elapsed(&self) -> Duration {
            Duration::from_secs(1)
        }
    }

    let config = FindLimitConfig {
        start_rate: 100,
        max_rate: 1_000,
        step_duration: Duration::from_secs(2),
        warmup: Duration::ZERO,
        cooldown: Duration::from_secs(1),
        ..cfg()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // Case 1: Zero measured non-warmup requests (e.g. max_in_flight: 0 or 100% shed)
    // must fail even if thresholds_passed == true and completed_iterations > 0.
    let mut zero_exec = FixedObsExecutor {
        obs: ProbeObservation {
            achieved_rps: 0.0,
            measured_requests: 0,
            scheduled_iterations: 200,
            thresholds_passed: true,
            ..ProbeObservation::default()
        },
    };
    let out_zero = rt
        .block_on(run_find_limit(&config, &mut zero_exec))
        .unwrap();
    assert_eq!(out_zero.max_sustainable_rps, None);
    assert_eq!(out_zero.stop_reason, FindLimitStopReason::FailedAtStart);
    assert_eq!(out_zero.bottleneck, Some(FailureClass::GeneratorSaturation));
    assert!(!out_zero.probes[0].verdict.passed);

    // Case 2: Low achieved-to-requested ratio (< MIN_ACHIEVED_RATE_RATIO) fails.
    let mut low_ratio_exec = FixedObsExecutor {
        obs: ProbeObservation {
            achieved_rps: 20.0,
            measured_requests: 40,
            scheduled_iterations: 200,
            thresholds_passed: true,
            ..ProbeObservation::default()
        },
    };
    let out_low = rt
        .block_on(run_find_limit(&config, &mut low_ratio_exec))
        .unwrap();
    assert_eq!(out_low.max_sustainable_rps, None);
    assert_eq!(out_low.stop_reason, FindLimitStopReason::FailedAtStart);
    assert_eq!(out_low.bottleneck, Some(FailureClass::GeneratorSaturation));
    assert!(!out_low.probes[0].verdict.passed);

    // Case 3: Genuine SLO failure with low achieved rate still classifies as TargetSlo.
    let mut slo_exec = FixedObsExecutor {
        obs: ProbeObservation {
            achieved_rps: 20.0,
            measured_requests: 40,
            scheduled_iterations: 200,
            thresholds_passed: false,
            threshold_failures: vec!["p99 < 100ms".into()],
            ..ProbeObservation::default()
        },
    };
    let out_slo = rt.block_on(run_find_limit(&config, &mut slo_exec)).unwrap();
    assert_eq!(out_slo.max_sustainable_rps, None);
    assert_eq!(out_slo.bottleneck, Some(FailureClass::TargetSlo));
}

#[test]
fn observation_from_details_excludes_shed_iterations_from_measured_load() {
    let mut detailed = DetailedRunSummary {
        summary: crate::engine::RunSummary {
            http_reqs_total: 0,
            completed_iterations: 500,
            policy_throttled_total: 500,
            ..Default::default()
        },
        service_latency: crate::engine::LatencyStatsMs::default(),
        co_latency: crate::engine::LatencyStatsMs::default(),
        scenario_stats: std::collections::BTreeMap::new(),
        thresholds_passed: true,
        threshold_outcomes: Vec::new(),
    };
    let obs_zero =
        observation_from_details(&detailed, Duration::from_secs(5), Duration::from_secs(5));
    assert_eq!(obs_zero.measured_requests, 0);
    assert_eq!(obs_zero.achieved_rps, 0.0);

    detailed.summary.http_reqs_total = 100;
    detailed.summary.completed_iterations = 500;
    detailed.summary.policy_throttled_total = 400;
    let obs_partial =
        observation_from_details(&detailed, Duration::from_secs(5), Duration::from_secs(5));
    assert_eq!(obs_partial.measured_requests, 100);
    assert!((obs_partial.achieved_rps - 20.0).abs() < 1e-9);
}
