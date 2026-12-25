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
pub mod worker_reset;

pub use authz::{JwksFetchFn, OidcVerifier, transport_jwks_fetcher, validate_oidc_config};
pub use data_sync::{
    SECRET_KEY_AWS_ACCESS_KEY_ID, SECRET_KEY_AWS_SECRET_ACCESS_KEY, SECRET_KEY_AWS_SESSION_TOKEN,
    SECRET_KEY_AWS_WEB_IDENTITY_TOKEN, SECRET_KEY_MTLS_CLIENT_CERT_PEM,
    SECRET_KEY_MTLS_CLIENT_KEY_PEM, collect_aws_sigv4_secret_entries,
};

/// Generated protobuf/gRPC types for `loadbench.cluster.v1`.
#[allow(clippy::result_large_err, clippy::large_enum_variant)]
pub mod pb {
    tonic::include_proto!("loadbench.cluster.v1");

    impl std::fmt::Debug for SecretEntry {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let should_redact =
                self.is_secret || loadbench_core::safety::is_sensitive_field_name(&self.name);
            let value: &dyn std::fmt::Debug = if should_redact {
                &"[REDACTED]"
            } else {
                &self.value
            };
            f.debug_struct("SecretEntry")
                .field("name", &self.name)
                .field("value", value)
                .field("is_secret", &self.is_secret)
                .finish()
        }
    }

    impl std::fmt::Debug for StartRunCommand {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let redacted_spec = format!("[REDACTED; {} bytes]", self.spec_yaml.len());
            f.debug_struct("StartRunCommand")
                .field("run_id", &self.run_id)
                .field("target_url", &self.target_url)
                .field("rate_per_sec", &self.rate_per_sec)
                .field("vus", &self.vus)
                .field("max_in_flight", &self.max_in_flight)
                .field("max_rps", &self.max_rps)
                .field("max_in_flight_limit", &self.max_in_flight_limit)
                .field("max_rps_limit", &self.max_rps_limit)
                .field("duration_ms", &self.duration_ms)
                .field("start_at_unix_ms", &self.start_at_unix_ms)
                .field("global_vu_offset", &self.global_vu_offset)
                .field("spec_yaml", &redacted_spec)
                .field("proto_bundle", &self.proto_bundle)
                .field("connections", &self.connections)
                .field(
                    "max_estimated_cost_nano_usd",
                    &self.max_estimated_cost_nano_usd,
                )
                .field("llm_operator_managed", &self.llm_operator_managed)
                .field("llm_operator_pricing", &self.llm_operator_pricing)
                .field("feeder_shards", &self.feeder_shards)
                .field("feeder_secrets", &self.feeder_secrets)
                .field("phase_allocations", &self.phase_allocations)
                .finish()
        }
    }

    impl std::fmt::Debug for RegisterWorkerRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RegisterWorkerRequest")
                .field("worker_id", &self.worker_id)
                .field("join_token", &"<redacted>")
                .field("max_rps_cap", &self.max_rps_cap)
                .field("max_in_flight_cap", &self.max_in_flight_cap)
                .field("client_time_unix_ms", &self.client_time_unix_ms)
                .field("features", &self.features)
                .finish()
        }
    }

    impl std::fmt::Debug for RegisterWorkerResponse {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RegisterWorkerResponse")
                .field("accepted", &self.accepted)
                .field("reason", &self.reason)
                .field("run_id", &self.run_id)
                .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
                .field("lease_timeout_ms", &self.lease_timeout_ms)
                .field("server_time_unix_ms", &self.server_time_unix_ms)
                .field("worker_session_token", &"<redacted>")
                .finish()
        }
    }

    impl std::fmt::Debug for ControlSubscribeRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ControlSubscribeRequest")
                .field("worker_id", &self.worker_id)
                .field("join_token", &"<redacted>")
                .finish()
        }
    }

    impl std::fmt::Debug for SecretSetUpdate {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SecretSetUpdate")
                .field("version", &self.version)
                .field("entries", &self.entries)
                .field("taint_secrets", &"<redacted>")
                .finish()
        }
    }

    impl From<loadbench_core::config::CompiledFeatures> for CompiledFeatures {
        fn from(features: loadbench_core::config::CompiledFeatures) -> Self {
            Self {
                protocols: features.protocols,
                http3: features.http3,
                telemetry: features.telemetry,
                scripting: features.scripting,
                llm: features.llm,
                m5_spec: features.m5_spec,
                wasm_hooks: features.wasm_hooks,
                feeder_sharding: true,
                object_store: features.object_store,
                ceiling_presence: features.ceiling_presence,
                per_phase_sharding: true,
            }
        }
    }

    impl From<&CompiledFeatures> for loadbench_core::config::CompiledFeatures {
        fn from(features: &CompiledFeatures) -> Self {
            Self {
                protocols: features.protocols,
                http3: features.http3,
                telemetry: features.telemetry,
                scripting: features.scripting,
                llm: features.llm,
                m5_spec: features.m5_spec,
                wasm_hooks: features.wasm_hooks,
                object_store: features.object_store,
                ceiling_presence: features.ceiling_presence,
            }
        }
    }

    #[cfg(test)]
    #[path = "pb_tests.rs"]
    mod tests;
}

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, SafetyPolicyError};
use thiserror::Error;
use url::Url;

/// Default coordinator-to-worker heartbeat interval.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

/// Generate a new random UUIDv4 string identifier.
#[must_use]
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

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

/// Parsed join token supporting either a raw secret or CA-pinned `ca256:<hex>:<secret>`.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedJoinToken {
    pub ca_pin_sha256: Option<String>,
    pub secret: String,
}

impl std::fmt::Debug for ParsedJoinToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedJoinToken")
            .field("ca_pin_sha256", &self.ca_pin_sha256)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl ParsedJoinToken {
    /// Parse a join token string.
    ///
    /// Supports `ca256:<64-hex-sha256>:<secret>` for CA-pinned join tokens,
    /// or a plain `<secret>` string.
    pub fn parse(raw: &str) -> Result<Self, ClusterError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ClusterError::InvalidToken(
                "join token must not be empty".to_string(),
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("ca256:") {
            let Some((pin, secret)) = rest.split_once(':') else {
                return Err(ClusterError::InvalidToken(
                    "expected ca256:<sha256_hex>:<secret>".to_string(),
                ));
            };
            let normalized_pin = pin.trim().to_ascii_lowercase();
            if normalized_pin.len() != 64 || !normalized_pin.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(ClusterError::InvalidToken(
                    "ca256 pin must be 64 lowercase/uppercase hex characters".to_string(),
                ));
            }
            if secret.is_empty() {
                return Err(ClusterError::InvalidToken(
                    "join token secret must not be empty".to_string(),
                ));
            }
            return Ok(Self {
                ca_pin_sha256: Some(normalized_pin),
                secret: secret.to_string(),
            });
        }
        Ok(Self {
            ca_pin_sha256: None,
            secret: trimmed.to_string(),
        })
    }
}

/// Security configuration for connecting to a cluster endpoint.
#[derive(Clone)]
pub struct EndpointSecurityConfig {
    pub endpoint: String,
    pub token: Option<String>,
    pub allow_insecure_http: bool,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
    pub ca_pin_sha256: Option<String>,
}

impl std::fmt::Debug for EndpointSecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointSecurityConfig")
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("ca_cert_pem", &self.ca_cert_pem)
            .field("client_cert_pem", &self.client_cert_pem)
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "<redacted>"),
            )
            .field("ca_pin_sha256", &self.ca_pin_sha256)
            .finish()
    }
}

/// Validated connection mode produced by [`validate_endpoint_security`].
#[derive(Clone)]
pub enum ValidatedTransport {
    Mtls {
        endpoint: String,
        ca_cert_pem: Vec<u8>,
        client_cert_pem: Vec<u8>,
        client_key_pem: Vec<u8>,
        token_secret: Option<String>,
    },
    InsecurePlaintext {
        endpoint: String,
        token_secret: Option<String>,
    },
}

impl std::fmt::Debug for ValidatedTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mtls {
                endpoint,
                ca_cert_pem,
                client_cert_pem,
                client_key_pem: _,
                token_secret,
            } => f
                .debug_struct("Mtls")
                .field("endpoint", endpoint)
                .field("ca_cert_pem", ca_cert_pem)
                .field("client_cert_pem", client_cert_pem)
                .field("client_key_pem", &"<redacted>")
                .field("token_secret", &token_secret.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::InsecurePlaintext {
                endpoint,
                token_secret,
            } => f
                .debug_struct("InsecurePlaintext")
                .field("endpoint", endpoint)
                .field("token_secret", &token_secret.as_ref().map(|_| "<redacted>"))
                .finish(),
        }
    }
}

/// Validate worker/client endpoint security rules:
/// - Refuses `--token` over plaintext `http://` unless `allow_insecure_http` is true.
/// - Refuses plaintext `http://` unless `allow_insecure_http` is true.
/// - Requires mTLS credentials (`ca_cert_pem`, `client_cert_pem`, `client_key_pem`) for `https://`.
/// - Verifies CA SHA-256 pin when supplied via `--ca-pin` or `ca256:<pin>:<secret>`.
pub fn validate_endpoint_security(
    cfg: &EndpointSecurityConfig,
) -> Result<ValidatedTransport, ClusterError> {
    let url = Url::parse(&cfg.endpoint)
        .map_err(|e| ClusterError::InvalidEndpoint(cfg.endpoint.clone(), e.to_string()))?;

    let parsed_token = match &cfg.token {
        Some(raw) => Some(ParsedJoinToken::parse(raw)?),
        None => None,
    };

    match url.scheme() {
        "http" => {
            if parsed_token.is_some() && !cfg.allow_insecure_http {
                return Err(ClusterError::PlaintextTokenRejected(cfg.endpoint.clone()));
            }
            if !cfg.allow_insecure_http {
                return Err(ClusterError::PlaintextDisallowed(cfg.endpoint.clone()));
            }
            Ok(ValidatedTransport::InsecurePlaintext {
                endpoint: cfg.endpoint.clone(),
                token_secret: parsed_token.map(|t| t.secret),
            })
        }
        "https" => {
            let ca = cfg
                .ca_cert_pem
                .clone()
                .ok_or(ClusterError::MissingTlsCredentials)?;
            let cert = cfg
                .client_cert_pem
                .clone()
                .ok_or(ClusterError::MissingTlsCredentials)?;
            let key = cfg
                .client_key_pem
                .clone()
                .ok_or(ClusterError::MissingTlsCredentials)?;

            let actual_pin = certs::pem_cert_sha256_hex(&ca)?;
            let expected_pin = cfg
                .ca_pin_sha256
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .or_else(|| parsed_token.as_ref().and_then(|t| t.ca_pin_sha256.clone()));

            if let Some(expected) = expected_pin
                && !constant_time_eq(expected.as_bytes(), actual_pin.as_bytes())
            {
                return Err(ClusterError::CaPinMismatch {
                    expected,
                    actual: actual_pin,
                });
            }

            Ok(ValidatedTransport::Mtls {
                endpoint: cfg.endpoint.clone(),
                ca_cert_pem: ca,
                client_cert_pem: cert,
                client_key_pem: key,
                token_secret: parsed_token.map(|t| t.secret),
            })
        }
        other => Err(ClusterError::InvalidEndpoint(
            cfg.endpoint.clone(),
            format!("unsupported scheme '{other}', expected https or http"),
        )),
    }
}

/// Constant-time byte slice equality check for join tokens and SHA-256 pins.
///
/// Both inputs are hashed with SHA-256 before fixed-length comparison so differing lengths do
/// not early-return.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use ring::digest::{SHA256, digest};
    use subtle::ConstantTimeEq;

    let da = digest(&SHA256, a);
    let db = digest(&SHA256, b);
    let mut ha = [0u8; 32];
    let mut hb = [0u8; 32];
    ha.copy_from_slice(da.as_ref());
    hb.copy_from_slice(db.as_ref());
    bool::from(ha.ct_eq(&hb))
}

/// Worker-side `3 * heartbeat_interval` dead-man lease tracker.
#[derive(Debug, Clone)]
pub struct DeadManLease {
    heartbeat_interval: Duration,
    lease_timeout: Duration,
    last_renewed: Arc<Mutex<Instant>>,
}

impl DeadManLease {
    /// Create a new lease with timeout `3 * heartbeat_interval`.
    #[must_use]
    pub fn new(heartbeat_interval: Duration) -> Self {
        let interval = if heartbeat_interval.is_zero() {
            DEFAULT_HEARTBEAT_INTERVAL
        } else {
            heartbeat_interval
        };
        Self {
            heartbeat_interval: interval,
            lease_timeout: interval.saturating_mul(3),
            last_renewed: Arc::new(Mutex::new(Instant::now())),
        }
    }

    #[must_use]
    pub const fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
    }

    #[must_use]
    pub const fn lease_timeout(&self) -> Duration {
        self.lease_timeout
    }

    /// Renew the lease upon receiving a valid coordinator heartbeat acknowledgement.
    pub fn renew(&self) {
        if let Ok(mut guard) = self.last_renewed.lock() {
            *guard = Instant::now();
        }
    }

    /// Returns `true` if `3 * heartbeat_interval` has elapsed since the last renewal.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.elapsed_since_renewal() >= self.lease_timeout
    }

    /// Duration elapsed since the last renewal.
    #[must_use]
    pub fn elapsed_since_renewal(&self) -> Duration {
        self.last_renewed
            .lock()
            .map(|guard| guard.elapsed())
            .unwrap_or(self.lease_timeout)
    }
}

/// Worker-side safety policy ceiling that clamps coordinator-assigned slices.
#[derive(Debug, Clone, Default)]
pub struct WorkerPolicyCeiling {
    pub policy: OperatorPolicy,
}

impl WorkerPolicyCeiling {
    /// Build from an optional `--policy` YAML file and CLI overrides.
    pub fn from_file_and_overrides(
        policy_path: Option<&std::path::Path>,
        overrides: &OperatorCliOverrides,
    ) -> Result<Self, ClusterError> {
        let policy = match policy_path {
            Some(path) => OperatorPolicy::from_file(path)?.intersect_cli(overrides),
            None => OperatorPolicy::from_cli(overrides),
        };
        Ok(Self { policy })
    }

    /// Clamp a coordinator-assigned `rate_per_sec` to `policy.max_rps`.
    #[must_use]
    pub fn clamp_rate(&self, requested_rate: u64) -> u64 {
        match self.policy.max_rps {
            Some(cap) => requested_rate.min(cap),
            None => requested_rate,
        }
    }

    /// Clamp a coordinator-assigned `max_in_flight` to `policy.max_in_flight`.
    #[must_use]
    pub fn clamp_in_flight(&self, requested_in_flight: u64) -> u64 {
        match self.policy.max_in_flight {
            Some(cap) => requested_in_flight.min(cap),
            None => requested_in_flight,
        }
    }

    /// Validate whether `target_url` host is permitted by worker `allow_hosts` (if configured).
    pub fn check_target_url(&self, target_url: &str) -> Result<(), ClusterError> {
        let url = Url::parse(target_url)
            .map_err(|_| ClusterError::PolicyViolation(target_url.to_string()))?;
        let host = url
            .host_str()
            .ok_or_else(|| ClusterError::PolicyViolation(target_url.to_string()))?;
        if self.policy.is_host_allowed(host) {
            Ok(())
        } else {
            Err(ClusterError::PolicyViolation(target_url.to_string()))
        }
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
