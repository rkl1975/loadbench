//! Background `ObserveCluster` sync task lifecycle and demotion cleanup.

use std::sync::Arc;
use std::time::Duration;

use kube::{Api, ResourceExt};
use loadbench_core::safety::Redactor;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::observe::observe_once;
use crate::context::Context;
use crate::crd::LoadTest;
use crate::error::{OperatorError, Result};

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

async fn wait_demoted(leader_rx: &mut watch::Receiver<bool>) {
    while *leader_rx.borrow_and_update() {
        if leader_rx.changed().await.is_err() {
            break;
        }
    }
}

/// Reconnect-with-backoff loop; ends on terminal phase or leader demotion.
pub(super) async fn sync_loop(ctx: Arc<Context>, ns: String, name: String) {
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
