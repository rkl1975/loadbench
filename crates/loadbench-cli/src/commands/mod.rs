//! CLI subcommand handlers.

#[cfg(feature = "cluster")]
pub mod certs;
#[cfg(feature = "cluster")]
pub mod cluster;
pub mod diff;
#[cfg(feature = "object-store")]
pub mod index;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod run;
