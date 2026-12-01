//! Spec importers for generating `loadbench.yaml` configurations.

pub(crate) mod common;
pub mod curl;
pub mod graphql;
pub mod graphql_schema;
pub mod har;
pub mod openapi;
pub mod postman;
#[cfg(feature = "protocols")]
pub mod proto;
