//! Shutdown signal waits, `Retry-After` parsing, phase schedule building,
//! and gRPC reflection pool initialization.

#[cfg(feature = "protocols")]
use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use tokio::sync::watch;

#[cfg(feature = "protocols")]
use crate::config::SpecKind;
use crate::config::{ConfigError, ExecutorKind, PhaseConfig, parse_duration};
#[cfg(feature = "protocols")]
use crate::engine::lifecycle::{CompiledStep, CompiledStepKind};
use crate::engine::pacer::PhaseSchedule;
#[cfg(feature = "protocols")]
use crate::protocols::{DynamicGrpcClient, ProtocolError, resolve_method_in_pool};

#[cfg(feature = "protocols")]
use super::runtime::{CachedGrpcClient, RunnerRuntime};
#[cfg(feature = "protocols")]
use super::types::RunnerError;

#[cfg(feature = "protocols")]
pub(super) async fn ensure_grpc_pool(rt: &RunnerRuntime) -> Result<(), RunnerError> {
    let Some(grpc_state) = rt.grpc.as_ref() else {
        return Ok(());
    };
    for (base, target) in &grpc_state.targets {
        if target.descriptor_pool.get().is_some() {
            continue;
        }
        if !grpc_state.reflection_enabled {
            return Err(RunnerError::Protocol(ProtocolError::Proto(
                "gRPC descriptors unavailable and reflection is disabled".to_string(),
            )));
        }
        let steps: Vec<&CompiledStep> = rt
            .scenarios
            .iter()
            .flat_map(|sc| &sc.steps)
            .map(|st| &st.compiled)
            .filter(|st| {
                st.protocol == SpecKind::Grpc && st.target_base(&rt.target_base) == base.as_str()
            })
            .collect();
        let connector = rt
            .target_connectors
            .get(base)
            .unwrap_or(&rt.protocol_connector);
        target
            .descriptor_pool
            .get_or_try_init(|| async {
                let client = DynamicGrpcClient::connect_with_reflection(
                    Arc::clone(connector),
                    &target.uri,
                    &[],
                    0,
                )
                .await?;
                let pool = client.descriptor_pool().clone();
                let mut first_calls_per_conn = None;
                for step in &steps {
                    if let CompiledStepKind::Grpc {
                        method,
                        calls_per_connection,
                        ..
                    } = &step.kind
                    {
                        resolve_method_in_pool(&pool, method)?;
                        first_calls_per_conn = first_calls_per_conn.or(*calls_per_connection);
                    }
                }
                if first_calls_per_conn != Some(1) {
                    let slot = grpc_state.clients.slot(0, &target.uri);
                    let mut guard = slot.lock().await;
                    if guard.is_none() {
                        *guard = Some(CachedGrpcClient {
                            client,
                            calls_used: 0,
                        });
                    }
                }
                Ok::<prost_reflect::DescriptorPool, ProtocolError>(pool)
            })
            .await?;
    }
    Ok(())
}

pub(super) async fn wait_for_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() == 0 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub(super) async fn wait_for_hard_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() < 2 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub(super) fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    headers
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::engine::retry::parse_retry_after_seconds)
}

pub(super) fn phase_has_zero_workload(phase: &PhaseConfig) -> bool {
    match phase.executor {
        ExecutorKind::ConstantVus => phase.vus == Some(0),
        ExecutorKind::RampingVus => phase.start_vus == Some(0) && phase.end_vus == Some(0),
        ExecutorKind::ConstantArrivalRate => phase.rate == Some(0),
        ExecutorKind::RampingArrivalRate => {
            phase.start_rate == Some(0) && phase.end_rate == Some(0)
        }
    }
}

pub(super) fn build_phase_schedule(
    phase: &PhaseConfig,
    phase_idx: usize,
    policy_max_in_flight: Option<u64>,
) -> Result<PhaseSchedule, ConfigError> {
    let dur = parse_duration(&phase.duration, &format!("/phases/{phase_idx}/duration"))?;
    let cap_in_flight = |configured: Option<u64>, default_val: usize| -> usize {
        let base = configured.map_or(default_val, |v| v as usize).max(1);
        match policy_max_in_flight {
            Some(cap) => base.min((cap as usize).max(1)),
            None => base,
        }
    };
    let cap_ramping_vus = |configured: Option<u64>, default_val: usize| -> usize {
        let base = configured.map_or(default_val, |v| v as usize);
        match policy_max_in_flight {
            Some(cap) => base.min(cap as usize),
            None => base,
        }
    };

    match phase.executor {
        ExecutorKind::ConstantArrivalRate => {
            let rate = phase.rate.unwrap_or(1) as f64;
            let max_in_flight = cap_in_flight(phase.max_in_flight, (rate as usize).max(64));
            Ok(PhaseSchedule::ConstantArrivalRate {
                rate,
                duration: dur,
                max_in_flight,
            })
        }
        ExecutorKind::RampingArrivalRate => {
            let start_rate = phase.start_rate.unwrap_or(0) as f64;
            let end_rate = phase.end_rate.unwrap_or(1) as f64;
            let peak = start_rate.max(end_rate) as usize;
            let max_in_flight = cap_in_flight(phase.max_in_flight, peak.max(64));
            Ok(PhaseSchedule::RampingArrivalRate {
                start_rate,
                end_rate,
                duration: dur,
                max_in_flight,
            })
        }
        ExecutorKind::ConstantVus => {
            let vus = cap_in_flight(phase.vus, 1);
            Ok(PhaseSchedule::ConstantVus { vus, duration: dur })
        }
        ExecutorKind::RampingVus => {
            let start_vus = cap_ramping_vus(phase.start_vus, 0);
            let end_vus = cap_ramping_vus(phase.end_vus, 1);
            Ok(PhaseSchedule::RampingVus {
                start_vus,
                end_vus,
                duration: dur,
            })
        }
    }
}
