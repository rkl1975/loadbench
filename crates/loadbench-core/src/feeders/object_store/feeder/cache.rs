//! Bounded LRU cache for hot rows fetched via HTTP Range GETs.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::feeders::FeederRow;

/// Runtime statistics for [`HotRowCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HotRowCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub len: usize,
    pub capacity: usize,
}

struct HotRowCacheInner {
    capacity: usize,
    map: HashMap<u64, FeederRow>,
    lru: VecDeque<u64>,
}

/// Bounded LRU cache for hot rows fetched via HTTP Range GETs (`zipf`, `random`, `per_vu`).
pub struct HotRowCache {
    inner: std::sync::Mutex<HotRowCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl HotRowCache {
    /// Create a new bounded [`HotRowCache`] holding at most `capacity` rows.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: std::sync::Mutex::new(HotRowCacheInner {
                capacity,
                map: HashMap::with_capacity(capacity.min(1024)),
                lru: VecDeque::with_capacity(capacity.min(1024)),
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Look up `row_idx`, promoting it to most-recently-used on hit.
    pub fn get(&self, row_idx: u64) -> Option<FeederRow> {
        let mut guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        if guard.capacity == 0 {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if let Some(row) = guard.map.get(&row_idx).cloned() {
            if let Some(pos) = guard.lru.iter().position(|&k| k == row_idx) {
                guard.lru.remove(pos);
                guard.lru.push_back(row_idx);
            }
            self.hits.fetch_add(1, Ordering::Relaxed);
            Some(row)
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// Insert `row` for `row_idx`, evicting the least-recently-used entry if at capacity.
    pub fn insert(&self, row_idx: u64, row: FeederRow) {
        let mut guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        if guard.capacity == 0 {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut entry) = guard.map.entry(row_idx) {
            entry.insert(row);
            if let Some(pos) = guard.lru.iter().position(|&k| k == row_idx) {
                guard.lru.remove(pos);
                guard.lru.push_back(row_idx);
            }
            return;
        }
        while guard.map.len() >= guard.capacity {
            if let Some(evict_key) = guard.lru.pop_front() {
                guard.map.remove(&evict_key);
            } else {
                break;
            }
        }
        guard.lru.push_back(row_idx);
        guard.map.insert(row_idx, row);
    }

    /// Return current hit/miss/occupancy statistics.
    pub fn stats(&self) -> HotRowCacheStats {
        let guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        HotRowCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            len: guard.map.len(),
            capacity: guard.capacity,
        }
    }
}
