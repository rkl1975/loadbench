//! Shutdown coordinator and in-flight request draining for [`TransportPool`](super::TransportPool).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{Notify, watch};

/// Shutdown coordinator tracking in-flight requests and `interrupted_iterations`.
#[derive(Debug)]
pub struct ShutdownController {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
    shutting_down: AtomicBool,
    in_flight: AtomicUsize,
    interrupted_iterations: AtomicU64,
    drained: Notify,
}

impl ShutdownController {
    pub fn new() -> Arc<Self> {
        let (tx, rx) = watch::channel(false);
        Arc::new(Self {
            tx,
            rx,
            shutting_down: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            interrupted_iterations: AtomicU64::new(0),
            drained: Notify::new(),
        })
    }

    /// Signal all in-flight and future requests to stop.
    pub fn trigger_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _ = self.tx.send(true);
    }

    /// Returns `true` if shutdown has been triggered.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Number of iterations aborted mid-flight due to shutdown.
    pub fn interrupted_iterations(&self) -> u64 {
        self.interrupted_iterations.load(Ordering::Relaxed)
    }

    /// Number of currently active in-flight requests.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Wait up to `graceful_stop` for in-flight requests to drain.
    /// Returns `true` if all in-flight requests drained before the deadline.
    // allow-public-api: used by transport_integration
    pub async fn wait_graceful_stop(&self, graceful_stop: Duration) -> bool {
        self.trigger_shutdown();
        if self.in_flight.load(Ordering::SeqCst) == 0 {
            return true;
        }
        tokio::time::timeout(graceful_stop, async {
            loop {
                let notified = self.drained.notified();
                if self.in_flight.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<bool> {
        self.rx.clone()
    }

    pub(super) fn enter_flight(self: &Arc<Self>) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlightGuard {
            controller: Arc::clone(self),
        }
    }

    pub(super) fn record_interrupted(&self) {
        self.interrupted_iterations.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) struct InFlightGuard {
    controller: Arc<ShutdownController>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.controller.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.controller.drained.notify_waiters();
        }
    }
}

pub(super) async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}
