//! Optimistic-concurrency warm worker-pool claim and release helpers.

use kube::api::{Patch, PatchParams};
use kube::{Api, ResourceExt};

use crate::context::Context;
use crate::crd::{ClusterPhase, LoadTestCluster};
use crate::error::{OperatorError, Result};

const CLAIM_ATTEMPTS: usize = 3;

async fn set_active(
    api: &Api<LoadTestCluster>,
    cur: &LoadTestCluster,
    active: Option<&str>,
) -> std::result::Result<(), kube::Error> {
    let name = cur.name_any();
    let st = cur.status.clone().unwrap_or_default();
    let (phase, runs) = match active {
        Some(_) => (ClusterPhase::Busy, st.runs_completed),
        None => (ClusterPhase::Ready, st.runs_completed + 1),
    };
    let patch = serde_json::json!({
        "metadata": { "resourceVersion": cur.resource_version() },
        "status": { "activeLoadTest": active, "phase": phase, "runsCompleted": runs },
    });
    api.patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map(|_| ())
}

fn is_conflict(e: &kube::Error) -> bool {
    matches!(e, kube::Error::Api(s) if s.code == 409)
}

/// Claim pool `cluster` in `ns` for `LoadTest` `lt`. Returns `false` if already busy.
pub async fn claim_pool(ctx: &Context, ns: &str, cluster: &str, lt: &str) -> Result<bool> {
    let api: Api<LoadTestCluster> = Api::namespaced(ctx.client.clone(), ns);
    for _ in 0..CLAIM_ATTEMPTS {
        let cur = api.get(cluster).await?;
        match cur
            .status
            .as_ref()
            .and_then(|s| s.active_load_test.as_deref())
        {
            Some(owner) if owner == lt => return Ok(true),
            Some(_) => return Ok(false),
            None => {}
        }
        match set_active(&api, &cur, Some(lt)).await {
            Ok(()) => return Ok(true),
            Err(e) if is_conflict(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

/// Release pool `cluster` after `LoadTest` `lt` finished. No-op if `lt` does not hold it.
pub async fn release_pool(ctx: &Context, ns: &str, cluster: &str, lt: &str) -> Result<()> {
    let api: Api<LoadTestCluster> = Api::namespaced(ctx.client.clone(), ns);
    for _ in 0..CLAIM_ATTEMPTS {
        let cur = api.get(cluster).await?;
        if cur
            .status
            .as_ref()
            .and_then(|s| s.active_load_test.as_deref())
            != Some(lt)
        {
            return Ok(());
        }
        match set_active(&api, &cur, None).await {
            Ok(()) => return Ok(()),
            Err(e) if is_conflict(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(OperatorError::InvalidSpec(format!(
        "release of pool {cluster} kept conflicting"
    )))
}
