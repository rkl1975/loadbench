//! Probe judgement, convergence check, AIMD ramp rule, and main search loop.

use std::time::Duration;

use super::types::{
    ADDITIVE_STEP_FRACTION, CeilingKind, FailureClass, FindLimitConfig, FindLimitError,
    FindLimitOutcome, FindLimitStopReason, GeneratorHealthGate, LATENCY_INFLATION_MIN_DELTA_MS,
    LATENCY_INFLATION_RATIO, MIN_ACHIEVED_RATE_RATIO, ProbeExecutor, ProbeObservation, ProbeRecord,
    ProbeRequest, ProbeVerdict,
};

/// Judge a probe against spec thresholds and the generator-health gate.
#[must_use]
pub fn evaluate_probe(obs: &ProbeObservation, gate: &GeneratorHealthGate) -> ProbeVerdict {
    let mut reasons = Vec::new();
    let slo_failed = !obs.thresholds_passed;
    if slo_failed {
        if obs.threshold_failures.is_empty() {
            reasons.push("threshold failed".to_string());
        } else {
            reasons.extend(
                obs.threshold_failures
                    .iter()
                    .map(|t| format!("threshold failed: {t}")),
            );
        }
    }
    let mut generator_failed = false;
    if obs.scheduled_iterations > 0 {
        let ratio = obs.dropped_iterations as f64 / obs.scheduled_iterations as f64;
        if ratio > gate.max_dropped_ratio {
            generator_failed = true;
            reasons.push(format!(
                "generator saturation: dropped_iterations {}/{} ({:.2}%) > {:.2}%",
                obs.dropped_iterations,
                obs.scheduled_iterations,
                ratio * 100.0,
                gate.max_dropped_ratio * 100.0
            ));
        }
    } else if obs.dropped_iterations > 0 {
        generator_failed = true;
        reasons.push(format!(
            "generator saturation: dropped_iterations {} with no scheduled iterations",
            obs.dropped_iterations
        ));
    }
    if obs.dispatch_lag_p99_ms > gate.max_dispatch_lag_p99_ms {
        generator_failed = true;
        reasons.push(format!(
            "generator saturation: dispatch_lag_p99_ms {:.1} > {:.1}",
            obs.dispatch_lag_p99_ms, gate.max_dispatch_lag_p99_ms
        ));
    }
    if obs.aborted {
        reasons.push("probe aborted (SIGINT or abort_on)".to_string());
    }
    ProbeVerdict {
        passed: !slo_failed && !generator_failed && !obs.aborted,
        slo_failed,
        generator_failed,
        reasons,
    }
}

/// Whether the bisection bracket `[lo, hi]` is within `precision` of `lo`.
#[must_use]
pub fn is_converged(lo: u64, hi: u64, precision: f64) -> bool {
    let width = hi.saturating_sub(lo);
    let tol = ((precision * lo as f64).floor() as u64).max(1);
    width <= tol
}

/// Next ramp rate (before ceiling clamping) under the AIMD increase rule.
#[must_use]
pub fn ramp_next_rate(rate: u64, growth_factor: f64, additive_step: Option<u64>) -> u64 {
    let next = match additive_step {
        Some(step) => rate.saturating_add(step.max(1)),
        None => (rate as f64 * growth_factor).ceil() as u64,
    };
    next.max(rate.saturating_add(1))
}

/// Run the capacity search with `executor`.
pub async fn run_find_limit<X: ProbeExecutor>(
    config: &FindLimitConfig,
    executor: &mut X,
) -> Result<FindLimitOutcome, FindLimitError<X::Error>> {
    config.validate().map_err(FindLimitError::Config)?;
    let (ceiling, ceiling_kind) = config.rate_ceiling();
    let budget = config.time_budget();
    let nominal = config.warmup + config.step_duration;

    let mut probes: Vec<ProbeRecord> = Vec::new();
    let mut lo: Option<u64> = None;
    let mut hi: Option<u64> = None;
    let mut best_probe: Option<usize> = None;
    let mut bottleneck: Option<FailureClass> = None;
    let mut baseline_p99: Option<f64> = None;
    let mut additive_step: Option<u64> = None;
    let mut overhead = config.probe_overhead;
    let mut next_rate = config.clamp_rate(config.start_rate);

    let stop_reason = loop {
        if probes.len() >= config.max_probes {
            break FindLimitStopReason::MaxProbes;
        }
        let pause = if probes.is_empty() {
            Duration::ZERO
        } else {
            config.cooldown
        };
        let estimate = nominal + overhead;
        if executor.elapsed() + pause + estimate > budget {
            break FindLimitStopReason::MaxDuration;
        }
        if !pause.is_zero() && !executor.cooldown(pause).await {
            break FindLimitStopReason::Aborted;
        }
        let started_at = executor.elapsed();
        if started_at + estimate > budget {
            break FindLimitStopReason::MaxDuration;
        }

        // Airtight clamp: no probe may exceed min(--max-rate, policy max_rps).
        let rate = config.clamp_rate(next_rate);
        let request = ProbeRequest {
            index: probes.len(),
            target_rps: rate,
            warmup: config.warmup,
            step_duration: config.step_duration,
            deadline: budget.saturating_sub(started_at),
        };
        let observation = match executor.run_probe(&request).await {
            Ok(obs) => obs,
            Err(error) => return Err(FindLimitError::Probe { error, probes }),
        };
        let finished_at = executor.elapsed();
        let took = finished_at
            .saturating_sub(started_at)
            .max(observation.elapsed);
        overhead = overhead.max(took.saturating_sub(nominal));

        let mut verdict = evaluate_probe(&observation, &config.health);
        let truncated = finished_at > budget;
        if truncated {
            verdict.passed = false;
            verdict
                .reasons
                .push("probe overran the time budget; excluded from the search".to_string());
        } else if !observation.aborted {
            if observation.measured_requests == 0 {
                verdict.passed = false;
                verdict.generator_failed = true;
                verdict
                    .reasons
                    .push("insufficient measured load: 0 non-warmup requests executed".to_string());
            } else if rate > 0 {
                let min_rps = rate as f64 * MIN_ACHIEVED_RATE_RATIO;
                if observation.achieved_rps < min_rps {
                    verdict.passed = false;
                    verdict.generator_failed = true;
                    verdict.reasons.push(format!(
                        "insufficient achieved rate: {:.1} rps < {:.1} rps ({:.0}% of target {} rps)",
                        observation.achieved_rps,
                        min_rps,
                        MIN_ACHIEVED_RATE_RATIO * 100.0,
                        rate
                    ));
                }
            }
        }
        let aborted = observation.aborted;
        let p99 = observation.p99_ms;
        let index = probes.len();
        probes.push(ProbeRecord {
            index,
            target_rps: rate,
            observation,
            verdict: verdict.clone(),
            truncated,
        });

        if aborted {
            break FindLimitStopReason::Aborted;
        }
        if truncated {
            break FindLimitStopReason::MaxDuration;
        }
        if verdict.passed {
            if lo.is_none_or(|l| rate >= l) {
                lo = Some(rate);
                best_probe = Some(index);
            }
            if baseline_p99.is_none() {
                baseline_p99 = Some(p99);
            }
        } else {
            if hi.is_none_or(|h| rate < h) {
                hi = Some(rate);
            }
            if bottleneck.is_none() {
                bottleneck = Some(if verdict.slo_failed {
                    FailureClass::TargetSlo
                } else {
                    FailureClass::GeneratorSaturation
                });
            }
        }

        let Some(l) = lo else {
            // The very first probe failed.
            break FindLimitStopReason::FailedAtStart;
        };
        match hi {
            None => {
                if rate >= ceiling {
                    break match ceiling_kind {
                        CeilingKind::Policy => FindLimitStopReason::PolicyCeiling,
                        CeilingKind::Search => FindLimitStopReason::SearchCeiling,
                    };
                }
                if additive_step.is_none()
                    && let Some(base) = baseline_p99
                    && base > 0.0
                    && p99 > base * LATENCY_INFLATION_RATIO
                    && p99 - base > LATENCY_INFLATION_MIN_DELTA_MS
                {
                    additive_step =
                        Some(((rate as f64 * ADDITIVE_STEP_FRACTION).ceil() as u64).max(1));
                }
                next_rate = ramp_next_rate(rate, config.growth_factor, additive_step);
            }
            Some(h) => {
                if is_converged(l, h, config.precision) {
                    break FindLimitStopReason::Converged;
                }
                next_rate = l + (h - l) / 2;
            }
        }
    };

    Ok(FindLimitOutcome {
        max_sustainable_rps: lo,
        best_probe,
        first_failing_rps: hi,
        stop_reason,
        bottleneck,
        policy_max_rps: config.policy_max_rps,
        rate_ceiling: ceiling,
        elapsed: executor.elapsed(),
        probes,
    })
}
