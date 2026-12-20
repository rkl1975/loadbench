//! `ObserveCluster` -> `LoadTest.status` synchronisation tasks.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use k8s_openapi::jiff::Timestamp;
use kube::{Api, ResourceExt};
use loadbench_cluster::EndpointSecurityConfig;
use loadbench_cluster::grpc::connect_coordinator_client;
use loadbench_cluster::observe::observe_cluster;
use loadbench_cluster::pb;
use loadbench_core::safety::Redactor;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::context::{Context, patch_loadtest_status_with_rv};
use crate::crd::{LoadTest, LoadTestPhase, LoadTestStatus};
use crate::error::{OperatorError, Result};
use crate::naming::{
    COORDINATOR_PORT, coordinator_dns, loadtest_coordinator_service, loadtest_mtls_secret,
};
use crate::secrets::load_operator_creds;
use crate::warm_pool::{pool_coordinator_service, pool_secret_name};

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const MAX_OBSERVE_ERROR_BYTES: usize = 256;

/// Scrub secrets and bound `observe_once` error diagnostics for `sync_loop` logging.
#[must_use]
pub fn format_bounded_observe_error(ns: &str, name: &str, err: &OperatorError) -> String {
    let scrubbed = Redactor::default().scrub_truncated_str(&err.to_string());
    let bounded = if scrubbed.len() <= MAX_OBSERVE_ERROR_BYTES {
        scrubbed
    } else {
        let mut end = MAX_OBSERVE_ERROR_BYTES;
        while end > 0 && !scrubbed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &scrubbed[..end])
    };
    format!("loadtest {ns}/{name} observe error: {bounded}")
}

fn lt_key(ctx: &Context, lt: &LoadTest) -> String {
    let ns = lt.namespace().unwrap_or_else(|| ctx.namespace.clone());
    format!("{ns}/{}", lt.name_any())
}

/// Ensure a background status sync task (keyed `"ns/name"`) is running for `lt`.
pub async fn ensure_status_sync(ctx: &Arc<Context>, lt: &LoadTest) -> Result<()> {
    if !*ctx.is_leader.borrow() {
        return Ok(());
    }
    let key = lt_key(ctx, lt);
    let mut tasks = ctx.status_tasks.lock().await;
    if let Some(h) = tasks.get(&key)
        && !h.is_finished()
    {
        return Ok(());
    }
    let ns = lt.namespace().unwrap_or_else(|| ctx.namespace.clone());
    let name = lt.name_any();
    let task_ctx = Arc::clone(ctx);
    let handle = tokio::spawn(async move { sync_loop(task_ctx, ns, name).await });
    tasks.insert(key, handle);
    Ok(())
}

/// Abort and forget the status sync task for `key` (`"ns/name"`), if any.
pub async fn stop_status_sync(ctx: &Context, key: &str) {
    let handle = {
        let mut tasks = ctx.status_tasks.lock().await;
        tasks.remove(key)
    };
    if let Some(handle) = handle {
        handle.abort();
    }
}

/// Abort and clear every active status sync task (e.g., on leader demotion).
pub async fn stop_all_status_sync(ctx: &Context) {
    let handles: Vec<JoinHandle<()>> = {
        let mut tasks = ctx.status_tasks.lock().await;
        tasks.drain().map(|(_, handle)| handle).collect()
    };
    for handle in handles {
        handle.abort();
    }
}

/// Watch `ctx.is_leader` and abort/clear all status sync tasks whenever leadership is lost
/// or the leader election sender closes.
#[must_use]
pub fn spawn_leader_demotion_cleanup(ctx: Arc<Context>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut leader_rx = ctx.is_leader.clone();
        let mut was_leader = *leader_rx.borrow_and_update();
        while leader_rx.changed().await.is_ok() {
            let now_leader = *leader_rx.borrow_and_update();
            if was_leader && !now_leader {
                stop_all_status_sync(&ctx).await;
            }
            was_leader = now_leader;
        }
        stop_all_status_sync(&ctx).await;
    })
}

/// Whether `p` is a terminal lifecycle phase.
#[must_use]
pub fn is_terminal(p: LoadTestPhase) -> bool {
    p.is_terminal()
}

async fn wait_demoted(leader_rx: &mut watch::Receiver<bool>) {
    while *leader_rx.borrow_and_update() {
        if leader_rx.changed().await.is_err() {
            break;
        }
    }
}

/// Reconnect-with-backoff loop; ends on terminal phase or leader demotion.
async fn sync_loop(ctx: Arc<Context>, ns: String, name: String) {
    let mut leader_rx = ctx.is_leader.clone();
    if !*leader_rx.borrow_and_update() {
        return;
    }
    let api: Api<LoadTest> = Api::namespaced(ctx.client.clone(), &ns);
    let mut backoff = INITIAL_BACKOFF;
    loop {
        if !*leader_rx.borrow_and_update() {
            return;
        }
        let done = tokio::select! {
            biased;
            () = wait_demoted(&mut leader_rx) => return,
            res = observe_once(&ctx, &api, &ns, &name) => match res {
                Ok(true) => true,
                Ok(false) => {
                    backoff = INITIAL_BACKOFF;
                    false
                }
                Err(e) => {
                    eprintln!("{}", format_bounded_observe_error(&ns, &name, &e));
                    false
                }
            }
        };
        if done {
            return;
        }
        tokio::select! {
            biased;
            () = wait_demoted(&mut leader_rx) => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Resolve `(mtls_secret_name, coordinator_dns_host)` for `lt` in `ns`.
#[must_use]
pub fn observe_target(lt: &LoadTest, ns: &str) -> (String, String) {
    let (secret_name, svc_name) = match lt.spec.cluster_ref.as_deref() {
        Some(cluster) => (pool_secret_name(cluster), pool_coordinator_service(cluster)),
        None => {
            let name = lt.name_any();
            (
                loadtest_mtls_secret(&name),
                loadtest_coordinator_service(&name),
            )
        }
    };
    (secret_name, coordinator_dns(&svc_name, ns))
}

/// Load operator mTLS credentials and build [`EndpointSecurityConfig`] for `lt`.
pub async fn build_observe_security(
    ctx: &Context,
    lt: &LoadTest,
    ns: &str,
) -> Result<EndpointSecurityConfig> {
    let (secret_name, host) = observe_target(lt, ns);
    let creds = load_operator_creds(&ctx.client, ns, &secret_name).await?;
    Ok(EndpointSecurityConfig {
        endpoint: format!("https://{host}:{COORDINATOR_PORT}"),
        token: Some(creds.join_token.clone()),
        allow_insecure_http: false,
        ca_cert_pem: Some(creds.ca_pem.clone().into_bytes()),
        client_cert_pem: Some(creds.cert_pem.clone().into_bytes()),
        client_key_pem: Some(creds.key_pem.clone().into_bytes()),
        ca_pin_sha256: Some(creds.ca_pin.clone()),
    })
}

/// One connect + stream session. `Ok(true)` when a terminal phase was observed.
pub async fn observe_once(
    ctx: &Context,
    api: &Api<LoadTest>,
    ns: &str,
    name: &str,
) -> Result<bool> {
    observe_once_with_endpoint(ctx, api, ns, name, None).await
}

/// Same as [`observe_once`], optionally overriding the coordinator endpoint URL (for tests).
pub async fn observe_once_with_endpoint(
    ctx: &Context,
    api: &Api<LoadTest>,
    ns: &str,
    name: &str,
    endpoint_override: Option<&str>,
) -> Result<bool> {
    let lt = api.get(name).await?;
    let mut status = lt.status.clone().unwrap_or_default();
    if is_terminal(status.phase) {
        return Ok(true);
    }
    let mut current_rv = lt.metadata.resource_version.clone();
    let mut current_phase = Some(status.phase);
    status.observed_generation = lt.metadata.generation.or(status.observed_generation);
    let run_id = status
        .run_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .ok_or(OperatorError::MissingField("status.runId"))?;

    let mut security = build_observe_security(ctx, &lt, ns).await?;
    if let Some(ep) = endpoint_override {
        security.endpoint = ep.to_string();
    }
    let (mut client, _) = connect_coordinator_client(&security)
        .await
        .map_err(|e| OperatorError::Rpc(e.to_string()))?;
    let mut stream = observe_cluster(&mut client, &run_id, ctx.config.observe_interval)
        .await
        .map_err(|e| OperatorError::Rpc(e.to_string()))?;

    let mut last_patch: Option<Instant> = None;
    while let Some(item) = stream.next().await {
        let ev = item.map_err(|e| OperatorError::Rpc(e.to_string()))?;
        status = status_from_event(&ev, &status);
        let terminal = is_terminal(status.phase);
        if terminal || last_patch.is_none_or(|t| t.elapsed() >= ctx.config.observe_interval) {
            match patch_loadtest_status_with_rv(
                api,
                name,
                &status,
                current_rv.as_deref(),
                current_phase,
            )
            .await?
            {
                Some(updated) => {
                    current_rv = updated.metadata.resource_version;
                    current_phase = updated.status.as_ref().map(|s| s.phase);
                }
                None => return Ok(true),
            }
            last_patch = Some(Instant::now());
        }
        if terminal {
            return Ok(true);
        }
    }
    Ok(false)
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use loadbench_core::safety::OperatorPolicy;

    use super::*;
    use crate::context::OperatorConfig;

    #[tokio::test]
    async fn sync_loop_exits_immediately_when_not_leader() {
        let (svc, mut handle) = tower_test::mock::pair::<
            http::Request<kube::client::Body>,
            http::Response<kube::client::Body>,
        >();
        let requests = Arc::new(Mutex::new(0usize));
        let reqs_clone = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Some((_req, _send)) = handle.next_request().await {
                *reqs_clone.lock().unwrap() += 1;
            }
        });
        let (_tx, rx) = watch::channel(false);
        let ctx = Arc::new(Context {
            client: kube::Client::new(svc, "ns"),
            namespace: "ns".to_string(),
            operator_policy: Arc::new(OperatorPolicy::default()),
            config: OperatorConfig {
                default_image: "ghcr.io/example/loadbench:test".to_string(),
                allowed_image_digests: Default::default(),
                policy_configmap: "loadbench-operator-policy".to_string(),
                lease_name: "loadbench-operator".to_string(),
                identity: "test".to_string(),
                requeue_interval: Duration::from_secs(30),
                job_ttl_seconds: 3600,
                observe_interval: Duration::from_millis(500),
            },
            is_leader: rx,
            status_tasks: tokio::sync::Mutex::new(HashMap::new()),
        });
        tokio::time::timeout(
            Duration::from_millis(200),
            sync_loop(ctx, "ns".to_string(), "lt1".to_string()),
        )
        .await
        .expect("sync_loop must exit immediately when not leader");
        assert_eq!(*requests.lock().unwrap(), 0);
    }
}
