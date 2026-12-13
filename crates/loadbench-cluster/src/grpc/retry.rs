//! Coordinator client connection setup and bounded exponential-backoff retry policy.

use std::time::{Duration, Instant};

use tokio::sync::watch;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};

use crate::pb::cluster_service_client::ClusterServiceClient;
use crate::{ClusterError, EndpointSecurityConfig, ValidatedTransport, validate_endpoint_security};

/// Configuration for bounded coordinator connection retries during cluster startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectRetryConfig {
    pub max_attempts: usize,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_elapsed: Duration,
    pub connect_timeout: Duration,
}

impl Default for ConnectRetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 15,
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(3),
            max_elapsed: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
        }
    }
}

fn is_transient_io_error_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    )
}

fn is_permanent_io_error_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::Unsupported
    )
}

/// Returns `true` if `err` represents a transient transport/connect error worth retrying
/// (e.g., `ConnectionRefused` while the coordinator is starting), and `false` for
/// permanent TLS (`rustls::Error`), permission, or invalid-input failures.
#[must_use]
pub fn is_transient_connect_error(err: &tonic::transport::Error) -> bool {
    let mut has_transient_io = false;
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<rustls::Error>() {
            return false;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io_err.get_ref()
                && (inner as &(dyn std::error::Error + 'static)).is::<rustls::Error>()
            {
                return false;
            }
            let kind = io_err.kind();
            if is_permanent_io_error_kind(kind) {
                return false;
            }
            if is_transient_io_error_kind(kind) {
                has_transient_io = true;
            }
        }
        cur = e.source();
    }

    if has_transient_io {
        return true;
    }

    let msg = err.to_string().to_ascii_lowercase();
    !(msg.contains("certificate")
        || msg.contains("rustls")
        || msg.contains("handshake")
        || msg.contains("invalid peer")
        || msg.contains("unknown issuer")
        || msg.contains("permission denied")
        || msg.contains("invalid input"))
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub(super) async fn connect_coordinator_client_inner(
    security: &EndpointSecurityConfig,
    config: ConnectRetryConfig,
    mut external_shutdown: Option<&mut watch::Receiver<bool>>,
) -> Result<
    Option<(
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    )>,
    ClusterError,
> {
    let validated = validate_endpoint_security(security)?;
    let (endpoint_str, token_secret, tls_opt) = match validated {
        ValidatedTransport::Mtls {
            endpoint,
            ca_cert_pem,
            client_cert_pem,
            client_key_pem,
            token_secret,
        } => {
            let tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(ca_cert_pem))
                .identity(Identity::from_pem(client_cert_pem, client_key_pem));
            (endpoint, token_secret, Some(tls))
        }
        ValidatedTransport::InsecurePlaintext {
            endpoint,
            token_secret,
        } => (endpoint, token_secret, None),
    };

    let mut endpoint = Endpoint::from_shared(endpoint_str)?;
    endpoint = endpoint.connect_timeout(config.connect_timeout);
    if let Some(tls) = tls_opt {
        endpoint = endpoint.tls_config(tls)?;
    }

    let max_attempts = config.max_attempts.max(1);
    let started = Instant::now();
    let mut backoff = config.initial_backoff;

    for attempt in 1..=max_attempts {
        if let Some(rx) = external_shutdown.as_ref()
            && *rx.borrow()
        {
            return Ok(None);
        }

        let connect_res = if let Some(rx) = external_shutdown.as_deref_mut() {
            tokio::select! {
                res = endpoint.connect() => res,
                () = wait_for_shutdown(rx) => return Ok(None),
            }
        } else {
            endpoint.connect().await
        };

        match connect_res {
            Ok(channel) => {
                return Ok(Some((ClusterServiceClient::new(channel), token_secret)));
            }
            Err(err) => {
                if !is_transient_connect_error(&err) || attempt == max_attempts {
                    return Err(ClusterError::Transport(err));
                }
                let elapsed = started.elapsed();
                if elapsed >= config.max_elapsed {
                    return Err(ClusterError::Transport(err));
                }
                let remaining = config.max_elapsed.saturating_sub(elapsed);
                let sleep_dur = backoff.min(config.max_backoff).min(remaining);
                if sleep_dur.is_zero() {
                    return Err(ClusterError::Transport(err));
                }

                if let Some(rx) = external_shutdown.as_deref_mut() {
                    tokio::select! {
                        () = tokio::time::sleep(sleep_dur) => {}
                        () = wait_for_shutdown(rx) => return Ok(None),
                    }
                } else {
                    tokio::time::sleep(sleep_dur).await;
                }

                backoff = backoff.saturating_mul(2).min(config.max_backoff);
            }
        }
    }

    unreachable!("loop always returns on attempt == max_attempts or Ok")
}

/// Connect a `tonic` channel to the coordinator, enforcing mTLS + CA-pinned join-token rules
/// with bounded exponential-backoff retry for transient startup failures.
pub async fn connect_coordinator_client(
    security: &EndpointSecurityConfig,
) -> Result<
    (
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    ),
    ClusterError,
> {
    connect_coordinator_client_with_retry(security, ConnectRetryConfig::default()).await
}

/// Connect a `tonic` channel to the coordinator with explicit [`ConnectRetryConfig`].
pub async fn connect_coordinator_client_with_retry(
    security: &EndpointSecurityConfig,
    config: ConnectRetryConfig,
) -> Result<
    (
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    ),
    ClusterError,
> {
    match connect_coordinator_client_inner(security, config, None).await? {
        Some(pair) => Ok(pair),
        None => unreachable!("external_shutdown is None"),
    }
}
