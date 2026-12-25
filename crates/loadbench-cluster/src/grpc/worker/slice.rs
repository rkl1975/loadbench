//! Worker spec slicing and per-phase allocation helpers.

use loadbench_core::config::Spec;

use crate::pb::StartRunCommand;

fn scale_phase_value(orig: u64, peak: u64, slice: u64) -> u64 {
    if slice == 0 || orig == 0 {
        return 0;
    }
    if peak == 0 || orig == peak {
        return slice;
    }
    ((u128::from(orig) * u128::from(slice) + (u128::from(peak) / 2)) / u128::from(peak))
        .min(u128::from(slice)) as u64
}

pub(in crate::grpc) fn start_run_max_in_flight(cmd: &StartRunCommand) -> Option<u64> {
    cmd.max_in_flight_limit
        .or_else(|| (cmd.max_in_flight > 0).then_some(cmd.max_in_flight))
}

pub(in crate::grpc) fn start_run_max_rps(cmd: &StartRunCommand) -> Option<u64> {
    cmd.max_rps_limit
        .or_else(|| (cmd.max_rps > 0).then_some(cmd.max_rps))
}

pub(in crate::grpc) fn clamp_optional_u64(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

pub fn apply_slice_to_worker_spec(
    spec: &mut Spec,
    clamped_rate: u64,
    vus: u64,
    clamped_in_flight: Option<u64>,
    clamped_max_rps: Option<u64>,
) {
    use loadbench_core::config::ExecutorKind;

    let mut peak_vus = 0u64;
    let mut peak_rate = 0u64;
    for phase in &spec.phases {
        if let Some(v) = phase.vus {
            peak_vus = peak_vus.max(v);
        }
        if let Some(v) = phase.start_vus {
            peak_vus = peak_vus.max(v);
        }
        if let Some(v) = phase.end_vus {
            peak_vus = peak_vus.max(v);
        }
        if let Some(r) = phase.rate {
            peak_rate = peak_rate.max(r);
        }
        if let Some(r) = phase.start_rate {
            peak_rate = peak_rate.max(r);
        }
        if let Some(r) = phase.end_rate {
            peak_rate = peak_rate.max(r);
        }
    }

    for phase in &mut spec.phases {
        match phase.executor {
            ExecutorKind::ConstantVus => {
                let orig = phase.vus.unwrap_or(vus);
                phase.vus = Some(scale_phase_value(orig, peak_vus, vus));
            }
            ExecutorKind::RampingVus => {
                let orig_s = phase.start_vus.unwrap_or(0);
                let orig_e = phase.end_vus.unwrap_or(vus);
                phase.start_vus = Some(scale_phase_value(orig_s, peak_vus, vus));
                phase.end_vus = Some(scale_phase_value(orig_e, peak_vus, vus));
            }
            ExecutorKind::ConstantArrivalRate => {
                let orig = phase.rate.unwrap_or(clamped_rate);
                phase.rate = Some(scale_phase_value(orig, peak_rate, clamped_rate));
            }
            ExecutorKind::RampingArrivalRate => {
                let orig_s = phase.start_rate.unwrap_or(0);
                let orig_e = phase.end_rate.unwrap_or(clamped_rate);
                phase.start_rate = Some(scale_phase_value(orig_s, peak_rate, clamped_rate));
                phase.end_rate = Some(scale_phase_value(orig_e, peak_rate, clamped_rate));
            }
        }
        if let Some(in_flight) = clamped_in_flight {
            phase.max_in_flight = Some(phase.max_in_flight.map_or(in_flight, |v| v.min(in_flight)));
        }
    }

    if let Some(max_rps) = clamped_max_rps {
        spec.safety.max_rps = Some(spec.safety.max_rps.map_or(max_rps, |v| v.min(max_rps)));
    }
    if let Some(in_flight) = clamped_in_flight {
        spec.safety.max_in_flight = Some(
            spec.safety
                .max_in_flight
                .map_or(in_flight, |v| v.min(in_flight)),
        );
    }
}

/// Apply coordinator-computed per-phase allocations directly to `spec.phases` (preserving
/// exact aggregate phase targets across workers), while still clamping `max_in_flight` and
/// `safety.max_rps` against the worker's effective slice ceilings.
pub fn apply_phase_allocations_to_worker_spec(
    spec: &mut Spec,
    phase_allocations: &[crate::pb::PhaseAllocation],
    clamped_in_flight: Option<u64>,
    clamped_max_rps: Option<u64>,
) {
    use loadbench_core::config::ExecutorKind;

    for (phase, alloc) in spec.phases.iter_mut().zip(phase_allocations.iter()) {
        match phase.executor {
            ExecutorKind::ConstantVus => {
                if let Some(v) = alloc.vus {
                    phase.vus = Some(v);
                }
            }
            ExecutorKind::RampingVus => {
                if let Some(v) = alloc.start_vus {
                    phase.start_vus = Some(v);
                }
                if let Some(v) = alloc.end_vus {
                    phase.end_vus = Some(v);
                }
            }
            ExecutorKind::ConstantArrivalRate => {
                if let Some(r) = alloc.rate {
                    phase.rate = Some(r);
                }
            }
            ExecutorKind::RampingArrivalRate => {
                if let Some(r) = alloc.start_rate {
                    phase.start_rate = Some(r);
                }
                if let Some(r) = alloc.end_rate {
                    phase.end_rate = Some(r);
                }
            }
        }
        if let Some(mif) = alloc.max_in_flight {
            phase.max_in_flight = Some(mif);
        }
        if let Some(in_flight) = clamped_in_flight {
            phase.max_in_flight = Some(phase.max_in_flight.map_or(in_flight, |v| v.min(in_flight)));
        }
    }

    if let Some(max_rps) = clamped_max_rps {
        spec.safety.max_rps = Some(spec.safety.max_rps.map_or(max_rps, |v| v.min(max_rps)));
    }
    if let Some(in_flight) = clamped_in_flight {
        spec.safety.max_in_flight = Some(
            spec.safety
                .max_in_flight
                .map_or(in_flight, |v| v.min(in_flight)),
        );
    }
}
