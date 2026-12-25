//! CLI subcommand handlers.

#[cfg(feature = "cluster")]
pub mod certs;
#[cfg(feature = "cluster")]
pub mod cluster;
pub mod common;
pub mod compare;
pub mod diff;
pub mod find_limit;
#[cfg(feature = "object-store")]
pub mod index;
pub mod init;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod replay;
pub mod report;
pub mod run;
pub mod schedule;
pub mod validate;
