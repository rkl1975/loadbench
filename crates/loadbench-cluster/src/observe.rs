//! `ObserveCluster` client helpers and `ClusterLiveEvent` -> [`LiveMetricsSnapshot`] mapping (M8).

use std::time::Duration;

use loadbench_core::engine::runner::{LIVE_ERROR_MESSAGE_MAX_CHARS, LIVE_ERROR_TAIL_CAP};
use loadbench_core::engine::{
    BreakerMargin, ErrorTailEntry, LiveMetricsSnapshot, StepLatencySnapshot,
};
use tonic::transport::Channel;

use crate::ClusterError;
use crate::pb;
use crate::pb::cluster_service_client::ClusterServiceClient;

/// Map an aggregated coordinator [`pb::ClusterLiveEvent`] into a [`LiveMetricsSnapshot`].
#[must_use]
pub fn live_event_to_snapshot(ev: &pb::ClusterLiveEvent) -> LiveMetricsSnapshot {
    let skip_errors = ev.recent_errors.len().saturating_sub(LIVE_ERROR_TAIL_CAP);
    LiveMetricsSnapshot {
        http_reqs_total: ev.http_reqs_total,
        http_req_failed: ev.http_req_failed,
        error_rate: ev.error_rate,
        p50_service_ms: ev.p50_ms,
        p95_service_ms: ev.p95_ms,
        p99_service_ms: ev.p99_ms,
        max_service_ms: ev.max_ms,
        in_flight_requests: ev.in_flight_requests,
        max_rps: ev.policy_max_rps,
        elapsed_ms: ev.elapsed_ms,
        paused: ev.paused,
        target_rps: (ev.target_rate_per_sec > 0).then_some(ev.target_rate_per_sec as f64),
        steps: ev
            .steps
            .iter()
            .map(|s| StepLatencySnapshot {
                scenario: s.scenario.clone(),
                step: s.step.clone(),
                count: s.count,
                errors: s.errors,
                p50_ms: s.p50_ms,
                p95_ms: s.p95_ms,
                p99_ms: s.p99_ms,
                max_ms: s.max_ms,
            })
            .collect(),
        recent_errors: ev
            .recent_errors
            .iter()
            .skip(skip_errors)
            .map(|e| ErrorTailEntry {
                timestamp_ms: e.timestamp_unix_ms,
                scenario: e.scenario.clone(),
                step: e.step.clone(),
                status: e.status.and_then(|s| u16::try_from(s).ok()),
                error: e.error.chars().take(LIVE_ERROR_MESSAGE_MAX_CHARS).collect(),
            })
            .collect(),
        breaker_margins: ev
            .breaker_margins
            .iter()
            .map(|b| BreakerMargin {
                name: b.name.clone(),
                current: b.current,
                limit: b.limit,
                margin: b.margin,
                tripped: b.tripped,
            })
            .collect(),
        ..Default::default()
    }
}

/// Open an `ObserveCluster` stream for `run_id` at `interval` (clamped server-side).
pub async fn observe_cluster(
    client: &mut ClusterServiceClient<Channel>,
    run_id: &str,
    interval: Duration,
) -> Result<tonic::Streaming<pb::ClusterLiveEvent>, ClusterError> {
    let interval_ms = u32::try_from(interval.as_millis()).unwrap_or(u32::MAX);
    let resp = client
        .observe_cluster(pb::ObserveClusterRequest {
            run_id: run_id.to_string(),
            interval_ms,
        })
        .await?;
    Ok(resp.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_event_to_snapshot_maps_and_bounds_recent_errors() {
        let mut entries: Vec<pb::ErrorTailEntry> = (0..25)
            .map(|i| pb::ErrorTailEntry {
                timestamp_unix_ms: 1_000 + i,
                scenario: "checkout".to_string(),
                step: format!("step-{i}"),
                status: Some(502),
                error: format!("err-{i}"),
                worker_id: format!("w-{}", i % 2),
            })
            .collect();
        entries[24].error = "a".repeat(700);
        entries[23].status = Some(u32::MAX);

        let ev = pb::ClusterLiveEvent {
            recent_errors: entries,
            ..Default::default()
        };
        let snap = live_event_to_snapshot(&ev);
        assert_eq!(snap.recent_errors.len(), LIVE_ERROR_TAIL_CAP);
        assert_eq!(snap.recent_errors[0].step, "step-5");
        assert_eq!(snap.recent_errors[0].status, Some(502));
        assert_eq!(snap.recent_errors[18].status, None);
        assert_eq!(
            snap.recent_errors[19].error.chars().count(),
            LIVE_ERROR_MESSAGE_MAX_CHARS
        );

        let empty_snap = live_event_to_snapshot(&pb::ClusterLiveEvent::default());
        assert!(empty_snap.recent_errors.is_empty());
    }
}
