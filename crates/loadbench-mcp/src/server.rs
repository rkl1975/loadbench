//! MCP server handler and `stdio` / Streamable HTTP transport runners.

use std::borrow::Cow;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use hyper_util::service::TowerToHyperService;
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv};
use rmcp::ErrorData as McpError;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde::Deserialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;

use crate::http_auth::{
    HttpAuthConfig, HttpAuthError, HttpAuthLayer, MtlsConfig, MtlsPeerVerified,
};

/// Errors returned by the MCP server runner.
#[derive(Debug, Error)]
pub enum McpServerError {
    #[error("HTTP auth configuration error: {0}")]
    Auth(#[from] HttpAuthError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("MCP transport/protocol error: {0}")]
    Protocol(String),
}

/// Configuration for Streamable HTTP MCP transport.
#[derive(Clone, Debug)]
pub struct HttpServerConfig {
    pub bind_addr: SocketAddr,
    pub auth: HttpAuthConfig,
    pub mtls: Option<MtlsConfig>,
}

/// Sandboxed MCP server handler for `loadbench`.
#[derive(Clone, Default)]
pub struct LoadbenchMcpServer;

impl LoadbenchMcpServer {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Deserialize)]
struct ValidateSpecParams {
    spec_yaml: String,
    #[serde(default)]
    allow_unresolved_env: bool,
}

fn validate_spec_tool() -> Tool {
    let schema: JsonObject = serde_json::from_value(serde_json::json!({
        "type": "object",
        "properties": {
            "spec_yaml": {
                "type": "string",
                "description": "YAML contents of a loadbench v1 scenario specification."
            },
            "allow_unresolved_env": {
                "type": "boolean",
                "description": "Allow unresolved ${ENV_VAR} placeholders without failing validation.",
                "default": false
            }
        },
        "required": ["spec_yaml"],
        "additionalProperties": false
    }))
    .expect("valid static JSON schema");

    Tool::new(
        Cow::Borrowed("validate_spec"),
        Cow::Borrowed(
            "Validate an inline loadbench.yaml string against the embedded v1 JSON Schema.",
        ),
        Arc::new(schema),
    )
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
        Ok(ListToolsResult::with_all_items(vec![validate_spec_tool()]))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        (name == "validate_spec").then(validate_spec_tool)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if request.name != "validate_spec" {
            return Err(McpError::invalid_params(
                format!("unknown tool: {}", request.name),
                None,
            ));
        }

        let args_value = serde_json::Value::Object(request.arguments.unwrap_or_default());
        let params: ValidateSpecParams = serde_json::from_value(args_value)
            .map_err(|err| McpError::invalid_params(format!("invalid arguments: {err}"), None))?;

        let result = config::validate_str_with_env(
            &params.spec_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: params.allow_unresolved_env,
            },
        );

        let payload = match result {
            Ok(_) => serde_json::json!({
                "valid": true,
                "violations": [],
            }),
            Err(ConfigError::SchemaValidation(violations)) => {
                let items: Vec<_> = violations
                    .into_iter()
                    .map(|v| {
                        serde_json::json!({
                            "path": v.instance_path,
                            "message": v.message,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "valid": false,
                    "violations": items,
                })
            }
            Err(ConfigError::EnvResolution(violations)) => {
                let items: Vec<_> = violations
                    .into_iter()
                    .map(|v| {
                        serde_json::json!({
                            "path": v.instance_path,
                            "message": v.message,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "valid": false,
                    "violations": items,
                })
            }
            Err(err) => serde_json::json!({
                "valid": false,
                "error": err.to_string(),
            }),
        };

        Ok(CallToolResult::success(vec![ContentBlock::text(payload.to_string())]).into())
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
    config.auth.validate()?;
    let router = build_http_router(server, config.auth)?;
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;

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
