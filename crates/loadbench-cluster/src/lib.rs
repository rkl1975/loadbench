//! Distributed cluster mode (`tonic` gRPC + mandatory mTLS, CA-pinned join tokens,
//! `3x` heartbeat dead-man lease, and isolated control RPCs).

pub mod authz;
pub mod certs;
pub mod coordinator;
pub mod data_sync;
pub mod feeder_shard;
pub mod grpc;
pub mod merge;
pub mod observe;
pub mod operator_assets;
pub mod worker_reset;

/// Generated protobuf/gRPC types for `loadbench.cluster.v1`.
#[allow(clippy::result_large_err, clippy::large_enum_variant)]
pub mod pb;

mod ceiling;
mod error;
mod join_token;
mod lease;
mod transport_security;

pub use authz::{JwksFetchFn, OidcVerifier, transport_jwks_fetcher, validate_oidc_config};
pub use ceiling::WorkerPolicyCeiling;
pub use data_sync::{
    SECRET_KEY_AWS_ACCESS_KEY_ID, SECRET_KEY_AWS_SECRET_ACCESS_KEY, SECRET_KEY_AWS_SESSION_TOKEN,
    SECRET_KEY_AWS_WEB_IDENTITY_TOKEN, SECRET_KEY_MTLS_CLIENT_CERT_PEM,
    SECRET_KEY_MTLS_CLIENT_KEY_PEM, collect_aws_sigv4_secret_entries,
};
pub use error::ClusterError;
pub use join_token::ParsedJoinToken;
pub use lease::{DEFAULT_HEARTBEAT_INTERVAL, DeadManLease};
pub use transport_security::{
    EndpointSecurityConfig, ValidatedTransport, validate_endpoint_security,
};

/// Generate a new random UUIDv4 string identifier.
#[must_use]
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
