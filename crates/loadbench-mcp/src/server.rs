//! MCP server handler and `stdio` / Streamable HTTP transport runners.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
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
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;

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
    mut config: HttpServerConfig,
) -> Result<(), McpServerError> {
    config.auth.validate()?;
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    if config.bind_addr.port() == 0 {
        config.auth.resolve_ephemeral_port(local_addr.port());
    }
    let router = build_http_router(server, config.auth)?;

    if let Some(mtls) = config.mtls {
        let rustls_config = mtls.build_rustls_server_config()?;
        let acceptor = TlsAcceptor::from(rustls_config);
        eprintln!("loadbench mcp: listening on https://{local_addr}/mcp (mTLS enabled)");

        loop {
            let (stream, peer_addr) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let router = router.clone();

            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("loadbench mcp: TLS handshake failed from {peer_addr}: {err}");
                        return;
                    }
                };
                let io = TokioIo::new(tls_stream);
                let svc = TowerToHyperService::new(tower::service_fn(
                    move |mut req: Request<hyper::body::Incoming>| {
                        req.extensions_mut().insert(MtlsPeerVerified);
                        let mapped = req.map(Body::new);
                        let router = router.clone();
                        async move { Ok::<_, Infallible>(router.oneshot(mapped).await.unwrap()) }
                    },
                ));
                if let Err(err) = HyperAutoBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await
                {
                    eprintln!("loadbench mcp: HTTP connection error from {peer_addr}: {err}");
                }
            });
        }
    } else {
        eprintln!("loadbench mcp: listening on http://{local_addr}/mcp");
        axum::serve(listener, router).await?;
        Ok(())
    }
}
