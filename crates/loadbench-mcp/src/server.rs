//! MCP server handler and `stdio` / Streamable HTTP transport runners.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use hyper_util::service::TowerToHyperService;
use rmcp::ErrorData as McpError;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;

const MAX_HTTP_CONNECTIONS: usize = 256;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 256;

/// Connection, handshake, header/first-request, and HTTP/2 keepalive bounds for the MCP server.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HttpServerLimits {
    pub(crate) max_connections: usize,
    pub(crate) tls_handshake_timeout: Duration,
    pub(crate) header_read_timeout: Duration,
    pub(crate) h2_keepalive_interval: Duration,
    pub(crate) h2_keepalive_timeout: Duration,
}

impl Default for HttpServerLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_HTTP_CONNECTIONS,
            tls_handshake_timeout: TLS_HANDSHAKE_TIMEOUT,
            header_read_timeout: HTTP_HEADER_READ_TIMEOUT,
            h2_keepalive_interval: HTTP2_KEEPALIVE_INTERVAL,
            h2_keepalive_timeout: HTTP2_KEEPALIVE_TIMEOUT,
        }
    }
}

async fn drive_with_first_request_deadline<F: Future>(
    conn: F,
    seen: Arc<AtomicBool>,
    timeout: Duration,
) -> Option<F::Output> {
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    tokio::pin!(conn);
    let mut deadline_armed = true;
    loop {
        tokio::select! {
            out = &mut conn => return Some(out),
            _ = &mut deadline, if deadline_armed => {
                if !seen.load(Ordering::Acquire) {
                    return None;
                }
                deadline_armed = false;
            }
        }
    }
}

use crate::http_auth::{
    HttpAuthConfig, HttpAuthError, HttpAuthLayer, MtlsConfig, MtlsPeerVerified,
};
use crate::sandbox::{McpSandbox, McpSandboxConfig, SandboxError};
use crate::tools::{RunRegistry, all_tools, dispatch_tool, get_tool_by_name};

/// Errors returned by the MCP server runner.
#[derive(Debug, Error)]
pub enum McpServerError {
    #[error("HTTP auth configuration error: {0}")]
    Auth(#[from] HttpAuthError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("MCP transport/protocol error: {0}")]
    Protocol(String),
    #[error("sandbox initialization error: {0}")]
    Sandbox(#[from] SandboxError),
}

/// Configuration for Streamable HTTP MCP transport.
#[derive(Clone, Debug)]
pub struct HttpServerConfig {
    pub bind_addr: SocketAddr,
    pub auth: HttpAuthConfig,
    pub mtls: Option<MtlsConfig>,
    /// Allow unencrypted HTTP on non-loopback bind addresses (default `false`).
    pub allow_insecure_http: bool,
}

impl HttpServerConfig {
    /// Validate authentication settings and reject cleartext non-loopback binds unless
    /// `mtls` or `allow_insecure_http` is enabled.
    pub fn validate_transport(&self) -> Result<(), HttpAuthError> {
        self.auth.validate()?;
        if self.mtls.is_none()
            && !self.allow_insecure_http
            && !loadbench_core::safety::canonicalize_ip(self.bind_addr.ip()).is_loopback()
        {
            return Err(HttpAuthError::InsecureNonLoopbackBind {
                bind_addr: self.bind_addr,
            });
        }
        Ok(())
    }
}

/// Sandboxed MCP server handler for `loadbench`.
#[derive(Clone)]
pub struct LoadbenchMcpServer {
    sandbox: Arc<McpSandbox>,
    registry: RunRegistry,
}

impl Default for LoadbenchMcpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl LoadbenchMcpServer {
    /// Construct a [`LoadbenchMcpServer`] with default [`McpSandboxConfig`] (`workspace_root = "."`).
    pub fn new() -> Self {
        Self::with_sandbox(
            McpSandbox::new(McpSandboxConfig::default())
                .expect("default workspace root '.' must be openable"),
        )
    }

    /// Construct a [`LoadbenchMcpServer`] with an explicit [`McpSandbox`].
    #[must_use]
    pub fn with_sandbox(sandbox: McpSandbox) -> Self {
        Self {
            sandbox: Arc::new(sandbox),
            registry: RunRegistry::new(),
        }
    }

    /// Access the server's [`McpSandbox`].
    #[must_use]
    pub fn sandbox(&self) -> &McpSandbox {
        &self.sandbox
    }

    /// Access the server's async [`RunRegistry`].
    #[must_use]
    pub fn registry(&self) -> &RunRegistry {
        &self.registry
    }
}

impl ServerHandler for LoadbenchMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "loadbench-mcp",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Sandboxed loadbench MCP server. Diagnostic logs are emitted strictly to stderr.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(all_tools()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        get_tool_by_name(name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let result = dispatch_tool(
            &request.name,
            request.arguments,
            &self.sandbox,
            &self.registry,
        )
        .await?;
        Ok(result.into())
    }
}

/// Run the MCP server over `stdio`. All diagnostics go to `stderr`; `stdout` carries
/// strictly JSON-RPC frames.
pub async fn serve_stdio(server: LoadbenchMcpServer) -> Result<(), McpServerError> {
    eprintln!("loadbench mcp: starting stdio transport");
    let running = server
        .serve(rmcp::transport::io::stdio())
        .await
        .map_err(|err| McpServerError::Protocol(err.to_string()))?;
    running
        .waiting()
        .await
        .map_err(|err| McpServerError::Protocol(err.to_string()))?;
    Ok(())
}

/// Run the MCP server over an arbitrary `(AsyncRead, AsyncWrite)` pair (used by tests).
pub async fn serve_rw<R, W>(
    server: LoadbenchMcpServer,
    reader: R,
    writer: W,
) -> Result<(), McpServerError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let running = server
        .serve((reader, writer))
        .await
        .map_err(|err| McpServerError::Protocol(err.to_string()))?;
    running
        .waiting()
        .await
        .map_err(|err| McpServerError::Protocol(err.to_string()))?;
    Ok(())
}

/// Build an authenticated `axum::Router` for the Streamable HTTP MCP transport.
///
/// `HttpAuthLayer` validates `Host`, `Origin`, and bearer/mTLS authentication before
/// any request reaches `StreamableHttpService`.
pub fn build_http_router(
    server: LoadbenchMcpServer,
    auth: HttpAuthConfig,
) -> Result<Router, McpServerError> {
    auth.validate()?;

    let mut http_config = StreamableHttpServerConfig::default();
    http_config.allowed_hosts = auth.allowed_hosts.clone();
    if auth.allowed_origins.is_empty() {
        http_config = http_config.enforce_origin_validation();
    } else {
        http_config.allowed_origins = auth.allowed_origins.clone();
    }

    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        http_config,
    );

    Ok(Router::new()
        .nest_service("/mcp", service)
        .layer(HttpAuthLayer::new(auth)))
}

/// Run the MCP server over Streamable HTTP (plain HTTP with bearer token, or HTTPS with mTLS).
pub async fn serve_http(
    server: LoadbenchMcpServer,
    config: HttpServerConfig,
) -> Result<(), McpServerError> {
    serve_http_with_limits(server, config, HttpServerLimits::default()).await
}

/// Internal runner accepting explicit connection and timeout bounds for deterministic tests.
pub(crate) async fn serve_http_with_limits(
    server: LoadbenchMcpServer,
    mut config: HttpServerConfig,
    limits: HttpServerLimits,
) -> Result<(), McpServerError> {
    config.validate_transport()?;
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    if config.bind_addr.port() == 0 {
        config.auth.resolve_ephemeral_port(local_addr.port());
    }
    let router = build_http_router(server, config.auth)?;
    let conn_limit = Arc::new(Semaphore::new(limits.max_connections.max(1)));

    let acceptor = match config.mtls {
        Some(mtls) => {
            let rustls_config = mtls.build_rustls_server_config()?;
            eprintln!("loadbench mcp: listening on https://{local_addr}/mcp (mTLS enabled)");
            Some(TlsAcceptor::from(rustls_config))
        }
        None => {
            eprintln!("loadbench mcp: listening on http://{local_addr}/mcp");
            None
        }
    };

    loop {
        let (stream, peer_addr) = match listener.accept().await {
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
        let acceptor = acceptor.clone();
        let router = router.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let mut builder = HyperAutoBuilder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_read_timeout);
            builder
                .http2()
                .timer(TokioTimer::new())
                .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
                .keep_alive_interval(Some(limits.h2_keepalive_interval))
                .keep_alive_timeout(limits.h2_keepalive_timeout);
            let first_request_seen = Arc::new(AtomicBool::new(false));

            if let Some(acceptor) = acceptor {
                let tls_stream = match tokio::time::timeout(
                    limits.tls_handshake_timeout,
                    acceptor.accept(stream),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        eprintln!("loadbench mcp: TLS handshake failed from {peer_addr}: {err}");
                        return;
                    }
                    Err(_) => {
                        eprintln!("loadbench mcp: TLS handshake timed out from {peer_addr}");
                        return;
                    }
                };
                let io = TokioIo::new(tls_stream);
                let seen = Arc::clone(&first_request_seen);
                let svc = TowerToHyperService::new(tower::service_fn(
                    move |mut req: Request<hyper::body::Incoming>| {
                        seen.store(true, Ordering::Release);
                        req.extensions_mut().insert(MtlsPeerVerified);
                        let mapped = req.map(Body::new);
                        let router = router.clone();
                        async move { Ok::<_, Infallible>(router.oneshot(mapped).await.unwrap()) }
                    },
                ));
                if let Some(Err(err)) = drive_with_first_request_deadline(
                    builder.serve_connection(io, svc),
                    first_request_seen,
                    limits.header_read_timeout,
                )
                .await
                {
                    eprintln!("loadbench mcp: HTTP connection error from {peer_addr}: {err}");
                }
            } else {
                let io = TokioIo::new(stream);
                let seen = Arc::clone(&first_request_seen);
                let svc = TowerToHyperService::new(tower::service_fn(
                    move |req: Request<hyper::body::Incoming>| {
                        seen.store(true, Ordering::Release);
                        let mapped = req.map(Body::new);
                        let router = router.clone();
                        async move { Ok::<_, Infallible>(router.oneshot(mapped).await.unwrap()) }
                    },
                ));
                if let Some(Err(err)) = drive_with_first_request_deadline(
                    builder.serve_connection(io, svc),
                    first_request_seen,
                    limits.header_read_timeout,
                )
                .await
                {
                    eprintln!("loadbench mcp: HTTP connection error from {peer_addr}: {err}");
                }
            }
        });
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
