use std::time::Duration;

use loadbench_core::safety::SafetyPolicyError;
use thiserror::Error;

use crate::data_sync;

/// Errors raised by cluster PKI, authentication, lease, or gRPC transport operations.
#[derive(Debug, Error)]
pub enum ClusterError {
    #[error(
        "refusing --token over plaintext http:// endpoint '{0}' without explicit --allow-insecure-http"
    )]
    PlaintextTokenRejected(String),

    #[error(
        "plaintext http:// endpoint '{0}' is disallowed because mTLS is mandatory (pass --allow-insecure-http to override)"
    )]
    PlaintextDisallowed(String),

    #[error("invalid cluster endpoint URL '{0}': {1}")]
    InvalidEndpoint(String, String),

    #[error("mTLS requires CA certificate, client/server certificate, and private key")]
    MissingTlsCredentials,

    #[error("CA pin mismatch: expected SHA-256 '{expected}', got '{actual}'")]
    CaPinMismatch { expected: String, actual: String },

    #[error("invalid join token format: {0}")]
    InvalidToken(String),

    #[error("certificate generation error: {0}")]
    CertGen(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("safety policy error: {0}")]
    Policy(#[from] SafetyPolicyError),

    #[error("target '{0}' rejected by worker safety policy")]
    PolicyViolation(String),

    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),

    #[error("gRPC status error: {0}")]
    RpcStatus(Box<tonic::Status>),

    #[error("worker dead-man lease expired after {0:?} without coordinator heartbeat renewal")]
    LeaseExpired(Duration),

    #[error("data sync error: {0}")]
    DataSync(#[from] data_sync::DataSyncError),

    #[error(
        "worker '{worker_id}' is missing required feature '{feature}' (needed for '{capability}'); rebuild worker with '--features {feature}' or '--all-features'"
    )]
    FeatureParityMismatch {
        worker_id: String,
        feature: String,
        capability: String,
    },

    #[error("configuration error: {0}")]
    Config(#[from] loadbench_core::config::ConfigError),

    #[error("worker registration rejected: {0}")]
    RegistrationRejected(String),

    #[error("cluster telemetry error: {0}")]
    TelemetryConfig(String),

    #[cfg(feature = "telemetry")]
    #[error("telemetry error: {0}")]
    Telemetry(#[from] loadbench_core::telemetry::TelemetryError),

    #[error("runner error: {0}")]
    Runner(#[from] loadbench_core::engine::RunnerError),

    #[error("metrics upload/ack failed: {0}")]
    MetricsAck(String),
}

impl From<tonic::Status> for ClusterError {
    fn from(status: tonic::Status) -> Self {
        Self::RpcStatus(Box::new(status))
    }
}
