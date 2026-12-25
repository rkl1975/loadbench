//! `LoadTestStatus` phase transitions, condition upserts, and event folding.

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use k8s_openapi::jiff::Timestamp;
use loadbench_cluster::pb;

use crate::crd::{LoadTestPhase, LoadTestStatus};

/// Whether `p` is a terminal lifecycle phase.
#[must_use]
pub fn is_terminal(p: LoadTestPhase) -> bool {
    p.is_terminal()
}

fn format_rfc3339(ts: Timestamp) -> String {
    Timestamp::from_second(ts.as_second()).map_or_else(|_| ts.to_string(), |t| t.to_string())
}

fn event_timestamp(ev: &pb::ClusterLiveEvent) -> Timestamp {
    if ev.timestamp_unix_ms > 0
        && let Ok(ms) = i64::try_from(ev.timestamp_unix_ms)
        && let Ok(ts) = Timestamp::from_millisecond(ms)
    {
        return ts;
    }
    Timestamp::now()
}

/// Insert or update a Kubernetes condition in `conditions`, preserving `last_transition_time`
/// when `status` is unchanged.
pub fn upsert_condition(
    conditions: &mut Vec<Condition>,
    type_: &str,
    status: &str,
    reason: &str,
    message: &str,
    observed_generation: Option<i64>,
    now: Timestamp,
) {
    if let Some(existing) = conditions.iter_mut().find(|c| c.type_ == type_) {
        if existing.status != status {
            existing.last_transition_time = Time(now);
        }
        existing.status = status.to_string();
        existing.reason = reason.to_string();
        existing.message = message.to_string();
        existing.observed_generation = observed_generation;
    } else {
        conditions.push(Condition {
            last_transition_time: Time(now),
            message: message.to_string(),
            observed_generation,
            reason: reason.to_string(),
            status: status.to_string(),
            type_: type_.to_string(),
        });
    }
}

/// Transition `status` to `phase`, populating `start_time`, `completion_time`, and
/// `conditions` (`Ready` plus terminal `Complete`/`Failed`/`Stopped`).
pub fn apply_phase_transition(
    status: &mut LoadTestStatus,
    phase: LoadTestPhase,
    reason: &str,
    message: &str,
    now: Timestamp,
) {
    status.phase = phase;
    match phase {
        LoadTestPhase::Provisioning | LoadTestPhase::Running | LoadTestPhase::Paused => {
            status.start_time.get_or_insert_with(|| format_rfc3339(now));
        }
        LoadTestPhase::Succeeded | LoadTestPhase::Failed | LoadTestPhase::Stopped => {
            status
                .completion_time
                .get_or_insert_with(|| format_rfc3339(now));
        }
        LoadTestPhase::Pending => {}
    }
    let ready_status = if phase == LoadTestPhase::Running {
        "True"
    } else {
        "False"
    };
    upsert_condition(
        &mut status.conditions,
        "Ready",
        ready_status,
        reason,
        message,
        status.observed_generation,
        now,
    );
    match phase {
        LoadTestPhase::Succeeded => upsert_condition(
            &mut status.conditions,
            "Complete",
            "True",
            reason,
            message,
            status.observed_generation,
            now,
        ),
        LoadTestPhase::Failed => upsert_condition(
            &mut status.conditions,
            "Failed",
            "True",
            reason,
            message,
            status.observed_generation,
            now,
        ),
        LoadTestPhase::Stopped => upsert_condition(
            &mut status.conditions,
            "Stopped",
            "True",
            reason,
            message,
            status.observed_generation,
            now,
        ),
        _ => {}
    }
}

/// Fold a coordinator live event into the previous `LoadTest` status.
#[must_use]
pub fn status_from_event(ev: &pb::ClusterLiveEvent, prev: &LoadTestStatus) -> LoadTestStatus {
    let mut s = prev.clone();
    let phase = match ev.status.as_str() {
        "pending" => LoadTestPhase::Provisioning,
        "running" | "stopping" => {
            if ev.paused {
                LoadTestPhase::Paused
            } else {
                LoadTestPhase::Running
            }
        }
        "paused" => LoadTestPhase::Paused,
        "finished" => LoadTestPhase::Succeeded,
        "aborted" => LoadTestPhase::Failed,
        _ => prev.phase,
    };
    s.paused = ev.paused || ev.status == "paused";
    let trimmed_run_id = ev.run_id.trim();
    if !trimmed_run_id.is_empty() {
        s.run_id = Some(trimmed_run_id.to_string());
    }
    s.ready_workers = u32::try_from(ev.workers.len()).unwrap_or(u32::MAX);
    s.http_reqs_total = ev.http_reqs_total;
    s.http_req_failed = ev.http_req_failed;
    s.error_rate = ev.error_rate;
    s.rps = ev.rps;
    s.p95_ms = ev.p95_ms;
    s.p99_ms = ev.p99_ms;
    s.last_observed_unix_ms = ev.timestamp_unix_ms;
    if !ev.abort_reason.is_empty() {
        s.message = Some(ev.abort_reason.clone());
    }
    let reason = match phase {
        LoadTestPhase::Pending => "Pending",
        LoadTestPhase::Provisioning => "Provisioning",
        LoadTestPhase::Running => "Running",
        LoadTestPhase::Paused => "Paused",
        LoadTestPhase::Succeeded => "Succeeded",
        LoadTestPhase::Failed => "Failed",
        LoadTestPhase::Stopped => "Stopped",
    };
    let msg = s.message.clone().unwrap_or_default();
    apply_phase_transition(&mut s, phase, reason, &msg, event_timestamp(ev));
    s
}
