//! Live metrics snapshots, latency statistics, threshold evaluation, and runtime pacer
//! controls on [`ScenarioRunner`](super::ScenarioRunner).

mod live;
mod summary;

pub use summary::latency_stats_from_hist;
