//! Prometheus `/metrics` HTTP scrape endpoint with optional constant-time Bearer authentication.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, Semaphore, watch};
use tokio::task::JoinHandle;

use crate::transport::pool::{TokioIo, TokioTimer};

use super::prometheus::{PROMETHEUS_TEXT_CONTENT_TYPE, TelemetryError, TelemetrySnapshot};

const MAX_METRICS_CONNECTIONS: usize = 256;
const METRICS_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Handle to a running Prometheus `/metrics` HTTP scrape endpoint.
pub struct MetricsServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MetricsServer {
    /// Bind and start serving `GET /metrics` on `addr` without authentication.
    pub async fn bind(
        addr: SocketAddr,
        snapshot: Arc<RwLock<TelemetrySnapshot>>,
    ) -> Result<Self, TelemetryError> {
        Self::bind_with_auth(addr, snapshot, None).await
    }

    /// Bind and start serving `GET /metrics` on `addr` with optional Bearer token authentication
    /// verified in constant time via [`crate::util::crypto::constant_time_eq`].
    pub async fn bind_with_auth(
        addr: SocketAddr,
        snapshot: Arc<RwLock<TelemetrySnapshot>>,
        auth_token: Option<String>,
    ) -> Result<Self, TelemetryError> {
        Self::bind_with_limits(
            addr,
            snapshot,
            auth_token,
            MAX_METRICS_CONNECTIONS,
            METRICS_HEADER_READ_TIMEOUT,
        )
        .await
    }

    pub(crate) async fn bind_with_limits(
        addr: SocketAddr,
        snapshot: Arc<RwLock<TelemetrySnapshot>>,
        auth_token: Option<String>,
        max_connections: usize,
        header_read_timeout: Duration,
    ) -> Result<Self, TelemetryError> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        if let Some(warning) =
            cleartext_non_loopback_auth_warning(local_addr, auth_token.as_deref())
        {
            eprintln!("warning: {warning}");
        }
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let auth_token = auth_token.map(Arc::<str>::from);
        let conn_limit = Arc::new(Semaphore::new(max_connections.max(1)));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let (stream, _peer) = match accepted {
                            Ok(pair) => pair,
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let snap = Arc::clone(&snapshot);
                        let tok = auth_token.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let snap = Arc::clone(&snap);
                                let tok = tok.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        handle_metrics_request(&req, &snap, tok.as_deref()).await,
                                    )
                                }
                            });
                            let _ = http1::Builder::new()
                                .timer(TokioTimer)
                                .header_read_timeout(header_read_timeout)
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            task,
        })
    }

    /// Return the local socket address the `/metrics` server is listening on.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully shut down the `/metrics` server and await task completion.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Return a startup warning when `/metrics` binds plain HTTP on a non-loopback address with
/// Bearer `auth_token` configured (never includes the token value).
pub(crate) fn cleartext_non_loopback_auth_warning(
    addr: SocketAddr,
    auth_token: Option<&str>,
) -> Option<String> {
    if crate::safety::canonicalize_ip(addr.ip()).is_loopback() {
        return None;
    }
    auth_token.is_some_and(|t| !t.trim().is_empty()).then(|| {
        format!(
            "/metrics is serving plain HTTP on non-loopback address {addr} with Bearer auth_token; \
             tokens travel in cleartext unless terminated behind TLS or a service mesh"
        )
    })
}

fn verify_bearer_auth(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Some(raw) = first.to_str().ok() else {
        return false;
    };
    let trimmed = raw.trim();
    let Some(prefix) = trimmed.get(..6) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let rest = &trimmed[6..];
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let provided = rest.trim();
    if provided.is_empty() {
        return false;
    }
    crate::util::crypto::constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

async fn handle_metrics_request(
    req: &Request<Incoming>,
    snapshot: &Arc<RwLock<TelemetrySnapshot>>,
    auth_token: Option<&str>,
) -> Response<Full<Bytes>> {
    if let Some(expected) = auth_token
        && !verify_bearer_auth(req.headers(), expected)
    {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(http::header::WWW_AUTHENTICATE, "Bearer")
            .header("content-type", "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"unauthorized\n")))
            .expect("static 401 response must build");
    }

    if req.uri().path() != "/metrics" {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("content-type", "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"not found\n")))
            .expect("static 404 response must build");
    }

    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", "GET, HEAD")
            .body(Full::new(Bytes::new()))
            .expect("static 405 response must build");
    }

    let body = {
        let guard = snapshot.read().await;
        if req.method() == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(guard.render_prometheus_text())
        }
    };

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", PROMETHEUS_TEXT_CONTENT_TYPE)
        .body(Full::new(body))
        .expect("200 metrics response must build")
}
