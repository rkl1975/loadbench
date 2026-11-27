//! Report formatters (JSON, NDJSON, JUnit XML, Markdown PR summary, and offline HTML).

pub const CRATE_NAME: &str = "loadbench-report";

pub mod json {}
pub mod ndjson {}
pub mod junit {}
pub mod markdown {}
