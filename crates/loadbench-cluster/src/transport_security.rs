use url::Url;

use crate::{ClusterError, ParsedJoinToken, certs};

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
                && !loadbench_core::util::crypto::constant_time_eq(
                    expected.as_bytes(),
                    actual_pin.as_bytes(),
                )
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
