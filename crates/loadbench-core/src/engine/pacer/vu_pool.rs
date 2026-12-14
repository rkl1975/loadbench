//! Indexed VU slot pool for open-loop pacing and shared atomic counters for closed-loop VUs.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug)]
struct VuSlotPoolInner {
    capacity: usize,
    free_ids: Mutex<Vec<usize>>,
    in_flight: AtomicUsize,
    dropped_iterations: AtomicU64,
    acquired_total: AtomicU64,
}

/// Fixed-capacity indexed VU slot pool (`vu_id: 0..max_in_flight`).
///
/// Open-loop pacers acquire a [`VuSlot`] before dispatching an iteration. When all slots are
/// busy, [`VuSlotPool::try_acquire`] immediately increments `dropped_iterations` and returns
/// `None` without spawning unbounded tasks.
#[derive(Debug, Clone)]
pub struct VuSlotPool {
    inner: Arc<VuSlotPoolInner>,
}

impl VuSlotPool {
    /// Creates a new pool with `max_in_flight` indexed slots (`0..max_in_flight`).
    #[must_use]
    pub fn new(max_in_flight: usize) -> Self {
        let free_ids: Vec<usize> = (0..max_in_flight).rev().collect();
        Self {
            inner: Arc::new(VuSlotPoolInner {
                capacity: max_in_flight,
                free_ids: Mutex::new(free_ids),
                in_flight: AtomicUsize::new(0),
                dropped_iterations: AtomicU64::new(0),
                acquired_total: AtomicU64::new(0),
            }),
        }
    }

    /// Attempts to acquire an indexed VU slot without blocking.
    ///
    /// Increments `dropped_iterations` and returns `None` if all slots are currently busy.
    #[must_use]
    pub fn try_acquire(&self) -> Option<VuSlot> {
        let id = {
            let mut guard = self
                .inner
                .free_ids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.pop()
        };
        match id {
            Some(vu_id) => {
                self.inner.in_flight.fetch_add(1, Ordering::Relaxed);
                self.inner.acquired_total.fetch_add(1, Ordering::Relaxed);
                Some(VuSlot {
                    vu_id,
                    pool: Arc::clone(&self.inner),
                })
            }
            None => {
                self.inner
                    .dropped_iterations
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Total configured slot capacity (`max_in_flight`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Current number of busy slots.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.inner.in_flight.load(Ordering::Relaxed)
    }

    /// Total iterations dropped due to full pool saturation.
    #[must_use]
    pub fn dropped_iterations(&self) -> u64 {
        self.inner.dropped_iterations.load(Ordering::Relaxed)
    }

    /// Total successful slot acquisitions.
    #[must_use]
    pub fn acquired_total(&self) -> u64 {
        self.inner.acquired_total.load(Ordering::Relaxed)
    }
}

/// RAII handle to an acquired VU slot. Automatically returns `vu_id` to the pool on drop.
#[derive(Debug)]
pub struct VuSlot {
    vu_id: usize,
    pool: Arc<VuSlotPoolInner>,
}

impl VuSlot {
    /// Zero-based VU slot index (`0..max_in_flight`).
    #[must_use]
    pub fn vu_id(&self) -> usize {
        self.vu_id
    }
}

impl Drop for VuSlot {
    fn drop(&mut self) {
        self.pool.in_flight.fetch_sub(1, Ordering::Relaxed);
        let mut guard = self
            .pool
            .free_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(self.vu_id);
    }
}

/// Shared counters for closed-loop VU tasks.
#[derive(Clone)]
pub(super) struct VuCounters {
    pub(super) dispatched: Arc<AtomicU64>,
    pub(super) completed: Arc<AtomicU64>,
    pub(super) iter_counter: Arc<AtomicU64>,
}

impl VuCounters {
    pub(super) fn new() -> Self {
        Self {
            dispatched: Arc::new(AtomicU64::new(0)),
            completed: Arc::new(AtomicU64::new(0)),
            iter_counter: Arc::new(AtomicU64::new(0)),
        }
    }
}
