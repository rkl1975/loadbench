//! gRPC connection slot management and streaming feeder row draws.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::engine::lifecycle::{CompiledStep, CompiledStepKind};
use crate::feeders::FeederOutcome;
use crate::protocols::{DynamicGrpcClient, ProtocolError};
use crate::safety::EphemeralTaintGuard;

use crate::engine::runner::runtime::{
    CachedGrpcClient, GrpcRuntimeState, GrpcTarget, RunnerRuntime,
};

/// Rows drawn from a step's `stream_feeder`.
pub(super) enum StreamRows {
    Rows(Vec<BTreeMap<String, String>>),
    /// `on_exhausted: stop` with no row left for this stream.
    Stop,
    Error(String),
}

fn grpc_target_for<'a>(
    rt: &'a RunnerRuntime,
    step: &CompiledStep,
) -> Result<(&'a GrpcRuntimeState, &'a GrpcTarget), ProtocolError> {
    rt.grpc
        .as_ref()
        .and_then(|state| {
            let target = state.targets.get(step.target_base(&rt.target_base))?;
            Some((state, target))
        })
        .ok_or_else(|| ProtocolError::Grpc("gRPC runtime state is not initialized".to_string()))
}

/// Draw up to `max_messages` rows. A feeder that runs out part-way yields a shorter stream; the
/// next attempt reports the exhaustion.
pub(super) async fn next_stream_rows(
    rt: &RunnerRuntime,
    step: &CompiledStep,
    vu_id: usize,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) -> StreamRows {
    let CompiledStepKind::Grpc {
        stream_feeder: Some(name),
        max_messages,
        ..
    } = &step.kind
    else {
        return StreamRows::Rows(Vec::new());
    };
    let Some(feeder) = rt.stream_feeders.get(name) else {
        return StreamRows::Error(format!("stream_feeder '{name}' is not open"));
    };
    let mut rows = Vec::new();
    for _ in 0..max_messages.unwrap_or(1) {
        match feeder.next_row(vu_id).await {
            Ok(FeederOutcome::Row(row)) => {
                for val in row.sensitive_values() {
                    taint_guard.add_ephemeral_secret(val);
                }
                rows.push(row.values);
            }
            Ok(_) if !rows.is_empty() => break,
            Ok(FeederOutcome::ExhaustedStop) => return StreamRows::Stop,
            Ok(FeederOutcome::ExhaustedError) => {
                return StreamRows::Error(format!("stream_feeder '{name}' is exhausted"));
            }
            Err(err) => return StreamRows::Error(err.to_string()),
        }
    }
    StreamRows::Rows(rows)
}

/// Drop the cached channel so the next call on this slot and target reconnects.
pub(super) async fn invalidate_grpc_client(rt: &RunnerRuntime, step: &CompiledStep, vu_id: usize) {
    if let Ok((state, target)) = grpc_target_for(rt, step) {
        state
            .clients
            .invalidate(state.slot_id(vu_id), &target.uri)
            .await;
    }
}

pub(super) async fn get_or_connect_grpc_client(
    rt: &RunnerRuntime,
    step: &CompiledStep,
    vu_id: usize,
    calls_per_connection: Option<usize>,
) -> Result<DynamicGrpcClient, ProtocolError> {
    let (grpc_state, target) = grpc_target_for(rt, step)?;
    if grpc_state.max_connections == Some(0) {
        return Err(ProtocolError::MaxInFlightExceeded { max: 0 });
    }
    let pool = target.descriptor_pool.get().cloned().ok_or_else(|| {
        ProtocolError::Proto("gRPC DescriptorPool is not initialized".to_string())
    })?;

    let slot = grpc_state
        .clients
        .slot(grpc_state.slot_id(vu_id), &target.uri);
    let mut guard = slot.lock().await;

    if let Some(entry) = guard.as_mut() {
        let under_limit = calls_per_connection.is_none_or(|limit| entry.calls_used < limit);
        if under_limit {
            entry.calls_used = entry.calls_used.saturating_add(1);
            return Ok(entry.client.clone());
        }
        *guard = None;
    }

    let client = DynamicGrpcClient::connect(
        Arc::clone(rt.connector_for(step)),
        &target.uri,
        pool,
        vu_id as u64,
    )
    .await?;

    if calls_per_connection != Some(1) {
        *guard = Some(CachedGrpcClient {
            client: client.clone(),
            calls_used: 1,
        });
    }
    Ok(client)
}
