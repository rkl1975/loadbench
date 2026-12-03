//! `ObserveCluster` -> `LoadTest.status` synchronisation tasks.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use kube::{Api, ResourceExt};
use loadbench_cluster::EndpointSecurityConfig;
use loadbench_cluster::grpc::connect_coordinator_client;
use loadbench_cluster::observe::observe_cluster;
use loadbench_cluster::pb;
use tokio::time::Instant;

use crate::context::{Context, patch_loadtest_status};
use crate::crd::{LoadTest, LoadTestPhase, LoadTestStatus};
use crate::error::{OperatorError, Result};
use crate::naming::{
    COORDINATOR_PORT, coordinator_dns, loadtest_coordinator_service, loadtest_mtls_secret,
};
use crate::secrets::load_operator_creds;

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

fn lt_key(lt: &LoadTest) -> String {
    format!("{}/{}", lt.namespace().unwrap_or_default(), lt.name_any())
}

/// Ensure a background status sync task (keyed `"ns/name"`) is running for `lt`.
pub async fn ensure_status_sync(ctx: &Arc<Context>, lt: &LoadTest) -> Result<()> {
    let key = lt_key(lt);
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
pub fn stop_status_sync(ctx: &Context, key: &str) {
    if let Ok(mut tasks) = ctx.status_tasks.try_lock()
        && let Some(handle) = tasks.remove(key)
    {
        handle.abort();
    }
}

fn is_terminal(p: LoadTestPhase) -> bool {
    matches!(
        p,
        LoadTestPhase::Succeeded | LoadTestPhase::Failed | LoadTestPhase::Stopped
    )
}

/// Reconnect-with-backoff loop; ends once the run reaches a terminal phase.
async fn sync_loop(ctx: Arc<Context>, ns: String, name: String) {
    let api: Api<LoadTest> = Api::namespaced(ctx.client.clone(), &ns);
    let mut backoff = INITIAL_BACKOFF;
    loop {
        match observe_once(&ctx, &api, &ns, &name).await {
            Ok(true) => return,
            Ok(false) => backoff = INITIAL_BACKOFF,
            Err(_) => {}
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// One connect + stream session. `Ok(true)` when a terminal phase was observed.
async fn observe_once(ctx: &Context, api: &Api<LoadTest>, ns: &str, name: &str) -> Result<bool> {
    let lt = api.get(name).await?;
    let mut status = lt.status.clone().unwrap_or_default();
    let run_id = status
        .run_id
        .clone()
        .ok_or(OperatorError::MissingField("status.runId"))?;

    let creds = load_operator_creds(&ctx.client, ns, &loadtest_mtls_secret(name)).await?;
    let host = coordinator_dns(&loadtest_coordinator_service(name), ns);
    let security = EndpointSecurityConfig {
        endpoint: format!("https://{host}:{COORDINATOR_PORT}"),
        token: Some(creds.join_token.clone()),
        allow_insecure_http: false,
        ca_cert_pem: Some(creds.ca_pem.clone().into_bytes()),
        client_cert_pem: Some(creds.cert_pem.clone().into_bytes()),
        client_key_pem: Some(creds.key_pem.clone().into_bytes()),
        ca_pin_sha256: Some(creds.ca_pin.clone()),
    };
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
            patch_loadtest_status(api, name, &status).await?;
            last_patch = Some(Instant::now());
        }
        if terminal {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fold a coordinator live event into the previous `LoadTest` status.
#[must_use]
pub fn status_from_event(ev: &pb::ClusterLiveEvent, prev: &LoadTestStatus) -> LoadTestStatus {
    let mut s = prev.clone();
    s.phase = match ev.status.as_str() {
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
    if !ev.run_id.is_empty() {
        s.run_id = Some(ev.run_id.clone());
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
    s
}
