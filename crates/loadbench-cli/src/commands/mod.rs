//! CLI subcommand handlers.

#[cfg(feature = "cluster")]
pub mod certs;
#[cfg(feature = "cluster")]
pub mod cluster;
pub mod diff;
#[cfg(feature = "object-store")]
pub mod index;
pub mod init_graphql;
pub mod init_har;
pub mod init_openapi;
pub mod init_postman;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod report;
pub mod run;
pub mod schedule;
