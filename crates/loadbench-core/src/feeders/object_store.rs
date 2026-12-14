//! Pure-Rust SSRF-pinned `object_store` / HTTP Range GET feeder, `.idx` sidecar
//! index builder/reader, and bounded hot-row LRU cache.
//!
//! All remote HTTP/HTTPS requests route through [`crate::transport::TransportPool`] with
//! [`crate::safety::SsrfPolicy`] enforcement (`hyper` + `tokio-rustls` `ring`, zero `reqwest` /
//! banned C deps).

mod feeder;
mod range_store;
mod sidecar;

pub use super::is_remote_uri;

pub use feeder::{HotRowCache, HotRowCacheStats, ObjectStoreIndexedFeeder};
pub(crate) use feeder::{open_remote_feeder, open_remote_shard};
pub use range_store::{HttpRangeStore, align_slice_to_newlines, resolve_object_uri};
pub use sidecar::{
    SidecarIndex, build_local_sidecar_index, build_remote_sidecar_index,
    build_remote_sidecar_index_with_store, default_remote_sidecar_uri, validate_remote_format,
};

#[cfg(test)]
use sidecar::SIDE_CAR_MAGIC;

#[cfg(test)]
#[path = "object_store_tests.rs"]
mod tests;
