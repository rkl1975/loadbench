//! Bounded hot-row LRU cache, indexed remote object-store feeder, and remote feeder openers.

mod cache;
#[allow(clippy::module_inception)]
mod feeder;
mod stream;

pub use cache::{HotRowCache, HotRowCacheStats};
pub use feeder::ObjectStoreIndexedFeeder;
pub(crate) use feeder::{open_remote_feeder, open_remote_shard};
