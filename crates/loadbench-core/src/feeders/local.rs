//! Local CSV/JSONL feeder types, streaming reader thread, and `Feeder` dispatcher.

mod bytes;
mod feeder;
mod parse;
mod stream;
mod types;

pub use feeder::Feeder;
#[cfg(feature = "object-store")]
pub(super) use feeder::FeederBackend;
pub(crate) use parse::{build_feeder_row, parse_csv_row_bytes, parse_jsonl_line_bytes};
#[cfg(feature = "object-store")]
pub(super) use stream::{STREAM_OPEN, StreamFeeder};
pub(crate) use types::exhausted_outcome;
pub use types::{
    FeederError, FeederFormat, FeederOptions, FeederOutcome, FeederRow, ObjectStoreAuthOptions,
    PreloadedFeederBytes, is_remote_uri,
};

#[cfg(test)]
mod bytes_tests;
