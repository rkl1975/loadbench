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
            let value: &dyn std::fmt::Debug = if self.is_secret {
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

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn secret_entries_are_redacted_in_debug_output() {
            let cmd = StartRunCommand {
                spec_yaml: r#"{"secret":"do-not-print-spec-yaml"}"#.into(),
                max_in_flight_limit: Some(0),
                max_rps_limit: Some(42),
                feeder_secrets: vec![
                    SecretEntry {
                        name: "feeders/users/object_store/credentials/secret_access_key".into(),
                        value: "test-secret-not-real".into(),
                        is_secret: true,
                    },
                    SecretEntry {
                        name: "region".into(),
                        value: "us-east-1".into(),
                        is_secret: false,
                    },
                ],
                ..StartRunCommand::default()
            };
            let dbg = format!("{cmd:?}");
            assert!(!dbg.contains("test-secret-not-real"), "{dbg}");
            assert!(!dbg.contains("do-not-print-spec-yaml"), "{dbg}");
            assert!(dbg.contains("[REDACTED]"), "{dbg}");
            assert!(
                dbg.contains(&format!("[REDACTED; {} bytes]", cmd.spec_yaml.len())),
                "{dbg}"
            );
            assert!(dbg.contains("max_in_flight_limit: Some(0)"), "{dbg}");
            assert!(dbg.contains("max_rps_limit: Some(42)"), "{dbg}");
            assert!(dbg.contains("us-east-1"), "{dbg}");
            let update = SecretSetUpdate {
                entries: cmd.feeder_secrets.clone(),
                ..SecretSetUpdate::default()
            };
            assert!(!format!("{update:?}").contains("test-secret-not-real"));
        }
    }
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJoinToken {
    pub ca_pin_sha256: Option<String>,
    pub secret: String,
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
#[derive(Debug, Clone)]
pub struct EndpointSecurityConfig {
    pub endpoint: String,
    pub token: Option<String>,
    pub allow_insecure_http: bool,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
    pub ca_pin_sha256: Option<String>,
}

/// Validated connection mode produced by [`validate_endpoint_security`].
#[derive(Debug, Clone)]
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
mod tests {
    use loadbench_core::safety::OperatorPolicy;

    use super::{ClusterError, WorkerPolicyCeiling, constant_time_eq};

    #[test]
    fn constant_time_eq_handles_equal_diff_len_and_empty() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
        assert!(!constant_time_eq(b"secret2", b"secret"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(!constant_time_eq(b"x", b""));
        assert!(!constant_time_eq(b"ab", b"ba"));
        let long_a = vec![0x5au8; 256];
        let mut long_b = long_a.clone();
        assert!(constant_time_eq(&long_a, &long_b));
        long_b[255] ^= 1;
        assert!(!constant_time_eq(&long_a, &long_b));
    }

    #[test]
    fn worker_policy_ceiling_check_target_url_matches_canonical_host_policy() {
        let unrestricted = WorkerPolicyCeiling::default();
        assert!(
            unrestricted
                .check_target_url("https://api.example.com/v1")
                .is_ok()
        );
        assert!(matches!(
            unrestricted.check_target_url("not-a-url"),
            Err(ClusterError::PolicyViolation(_))
        ));

        let deny_all = WorkerPolicyCeiling {
            policy: OperatorPolicy {
                allow_hosts: Some(Vec::new()),
                ..Default::default()
            },
        };
        assert!(matches!(
            deny_all.check_target_url("https://api.example.com/v1"),
            Err(ClusterError::PolicyViolation(_))
        ));

        let wildcard = WorkerPolicyCeiling {
            policy: OperatorPolicy {
                allow_hosts: Some(vec!["*.example.com".to_string(), "*.".to_string()]),
                ..Default::default()
            },
        };
        assert!(
            wildcard
                .check_target_url("https://api.example.com/")
                .is_ok()
        );
        assert!(matches!(
            wildcard.check_target_url("https://example.com/"),
            Err(ClusterError::PolicyViolation(_))
        ));
        assert!(matches!(
            wildcard.check_target_url("https://foo./"),
            Err(ClusterError::PolicyViolation(_))
        ));

        let ipv6_yaml =
            OperatorPolicy::from_yaml_str("allow_hosts:\n  - \"[2001:DB8::1]\"\n").unwrap();
        let ipv6_ceiling = WorkerPolicyCeiling { policy: ipv6_yaml };
        assert!(
            ipv6_ceiling
                .check_target_url("https://[2001:db8::1]/")
                .is_ok()
        );
        assert!(
            ipv6_ceiling
                .check_target_url("https://[2001:DB8::1]/")
                .is_ok()
        );
        assert!(matches!(
            ipv6_ceiling.check_target_url("https://[2001:db8::2]/"),
            Err(ClusterError::PolicyViolation(_))
        ));
    }
}
