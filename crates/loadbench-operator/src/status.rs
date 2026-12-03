//! `ObserveCluster` -> `LoadTest.status` synchronisation tasks.

use std::sync::Arc;

use loadbench_cluster::pb;

use crate::context::Context;
use crate::crd::{LoadTest, LoadTestStatus};
use crate::error::Result;

// M8 stub: B5 calls the coordinator over `tonic` from the status sync task.
use tonic as _;

/// Ensure a background status sync task (keyed `"ns/name"`) is running for `lt`.
// M8 stub: no-op until B5 lands the ObserveCluster sync task.
pub async fn ensure_status_sync(ctx: &Arc<Context>, lt: &LoadTest) -> Result<()> {
    let _ = (ctx, lt);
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

/// Fold a coordinator live event into the previous `LoadTest` status.
#[must_use]
pub fn status_from_event(ev: &pb::ClusterLiveEvent, prev: &LoadTestStatus) -> LoadTestStatus {
    let _ = (ev, prev);
    todo!("M8 B5: status_from_event")
}
