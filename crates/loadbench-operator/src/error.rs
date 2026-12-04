//! Operator error type.

/// Errors raised by operator reconcilers, policy loading, and coordinator RPCs.
#[derive(Debug, thiserror::Error)]
pub enum OperatorError {
    #[error("kube: {0}")]
    Kube(#[from] kube::Error),
    #[error("cert: {0}")]
    Cert(String),
    #[error("invalid spec: {0}")]
    InvalidSpec(String),
    #[error("policy: {0}")]
    Policy(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("rpc: {0}")]
    Rpc(String),
    #[error("missing field: {0}")]
    MissingField(&'static str),
}

/// Operator result alias.
pub type Result<T, E = OperatorError> = std::result::Result<T, E>;
