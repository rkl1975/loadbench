//! Safe buffered `pread` / reader-thread test-data feeders and pre-compiled templates.
//!
//! Zero `unsafe` `memmap2` is used anywhere in this module:
//! - Sequential modes (`shared`, `unique`) run a dedicated OS reader thread over a buffered
//!   `std::fs::File` feeding a bounded `tokio::sync::mpsc` channel.
//! - Indexed modes (`per_vu`, `random`, `zipf`) build a startup `Vec<u64>` byte-offset index
//!   using a buffered `std::fs::File` and serve rows via `pread` (`FileExt::read_at` on Unix).

pub mod idx;
#[cfg(feature = "llm")]
pub mod llm_prompt;
pub mod local;
#[cfg(feature = "object-store")]
pub mod object_store;
#[cfg(feature = "object-store")]
pub use object_store::auth as object_store_auth;
pub mod remote_uri;
pub mod shard;
pub mod template;
#[cfg(test)]
mod tests;

pub use local::{
    Feeder, FeederError, FeederFormat, FeederOptions, FeederOutcome, FeederRow,
    ObjectStoreAuthOptions, PreloadedFeederBytes, is_remote_uri,
};
pub use remote_uri::{
    DEFAULT_S3_REGION, resolve_object_store_uri, resolve_object_uri,
    validate_object_store_endpoint, validate_s3_region,
};
pub use shard::{FeederShard, FeederShardPlan};
pub use template::{CompiledTemplate, Generator, TemplateContext, TemplateError, TemplateSegment};

pub(crate) use idx::sample_zipf;
#[cfg(feature = "object-store")]
pub(crate) use idx::{MAX_EXACT_ZIPF_CDF, build_zipf_cdf};
pub(crate) use local::exhausted_outcome;
#[cfg(feature = "object-store")]
use local::{FeederBackend, STREAM_OPEN, StreamFeeder};
#[cfg(feature = "object-store")]
pub(crate) use local::{build_feeder_row, parse_csv_row_bytes, parse_jsonl_line_bytes};
