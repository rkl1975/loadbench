//! Pure-Rust SSRF-pinned HTTP Range client and newline-aligned byte-range helper.

mod align;
mod content_range;
mod store;

pub use align::align_slice_to_newlines;
pub use store::{HttpRangeStore, resolve_object_uri};
