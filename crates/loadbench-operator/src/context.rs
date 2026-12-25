//! Shared reconciler context and status patch helper.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use kube::Api;
use kube::api::{Patch, PatchParams};
use loadbench_core::safety::OperatorPolicy;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::crd::{LoadTest, LoadTestPhase, LoadTestStatus};
use crate::error::Result;

/// Static operator configuration from CLI flags / env.
#[derive(Debug, Clone)]
pub struct OperatorConfig {
    pub default_image: String,
    /// Exact untagged `repository@sha256:<64 lowercase hex>` references approved for
    /// custom-resource `spec.image` overrides. Empty denies every override.
    pub allowed_image_digests: BTreeSet<String>,
    pub policy_configmap: String,
    pub lease_name: String,
    pub identity: String,
    pub requeue_interval: Duration,
    pub job_ttl_seconds: i32,
    pub observe_interval: Duration,
}

/// Shared state handed to every reconcile call.
pub struct Context {
    pub client: kube::Client,
    pub namespace: String,
    /// Immutable operator policy (`--operator-policy-configmap`); never widened by a CR.
    pub operator_policy: Arc<OperatorPolicy>,
    pub config: OperatorConfig,
    /// `true` while this replica holds the leader lease.
    pub is_leader: watch::Receiver<bool>,
    /// Per-`LoadTest` status sync tasks keyed by `"ns/name"`.
    pub status_tasks: tokio::sync::Mutex<HashMap<String, JoinHandle<()>>>,
}

fn build_status_merge_patch(
    status_value: serde_json::Value,
    resource_version: Option<&str>,
) -> serde_json::Value {
    match resource_version.filter(|rv| !rv.is_empty()) {
        Some(rv) => serde_json::json!({
            "metadata": { "resourceVersion": rv },
            "status": status_value,
        }),
        None => serde_json::json!({ "status": status_value }),
    }
}

/// Merge-patch `LoadTest` `/status` subresource using an explicit `resourceVersion` and
/// current phase guard. Returns `Ok(None)` without patching if `current_phase` is already
/// terminal.
pub async fn patch_loadtest_status_with_rv(
    api: &Api<LoadTest>,
    name: &str,
    s: &LoadTestStatus,
    resource_version: Option<&str>,
    current_phase: Option<LoadTestPhase>,
) -> Result<Option<LoadTest>> {
    if current_phase.is_some_and(LoadTestPhase::is_terminal) {
        return Ok(None);
    }
    let patch = build_status_merge_patch(serde_json::to_value(s)?, resource_version);
    let updated = api
        .patch_status(name, &PatchParams::default(), &Patch::Merge(&patch))
        .await?;
    Ok(Some(updated))
}

/// Merge-patch `LoadTest` `/status` subresource after fetching the current `LoadTest` to
/// enforce `resourceVersion` optimistic concurrency and reject overwrites of terminal phases.
pub async fn patch_loadtest_status(
    api: &Api<LoadTest>,
    name: &str,
    s: &LoadTestStatus,
) -> Result<()> {
    let cur = api.get(name).await?;
    let _ = patch_loadtest_status_with_rv(
        api,
        name,
        s,
        cur.metadata.resource_version.as_deref(),
        cur.status.as_ref().map(|st| st.phase),
    )
    .await?;
    Ok(())
}

/// Merge-patch specific `LoadTest` `/status` fields using an explicit `resourceVersion` and
/// current phase guard. Returns `Ok(None)` without patching if `current_phase` is already
/// terminal.
pub async fn patch_loadtest_status_fields_with_rv(
    api: &Api<LoadTest>,
    name: &str,
    status_patch: serde_json::Value,
    resource_version: Option<&str>,
    current_phase: Option<LoadTestPhase>,
) -> Result<Option<LoadTest>> {
    if current_phase.is_some_and(LoadTestPhase::is_terminal) {
        return Ok(None);
    }
    let patch = build_status_merge_patch(status_patch, resource_version);
    let updated = api
        .patch_status(name, &PatchParams::default(), &Patch::Merge(&patch))
        .await?;
    Ok(Some(updated))
}

/// Merge-patch specific `LoadTest` `/status` fields without overwriting unrelated status fields,
/// guarded by `resourceVersion` and terminal-phase checks.
pub async fn patch_loadtest_status_fields(
    api: &Api<LoadTest>,
    name: &str,
    status_patch: serde_json::Value,
) -> Result<()> {
    let cur = api.get(name).await?;
    let _ = patch_loadtest_status_fields_with_rv(
        api,
        name,
        status_patch,
        cur.metadata.resource_version.as_deref(),
        cur.status.as_ref().map(|st| st.phase),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
#[path = "context_tests.rs"]
mod tests;
