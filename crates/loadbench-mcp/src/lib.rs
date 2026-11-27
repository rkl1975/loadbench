//! Sandboxed MCP server (`loadbench mcp`) over `stdio` and Streamable HTTP.

pub const CRATE_NAME: &str = "loadbench-mcp";

pub mod http_auth;
pub mod server;

pub use http_auth::{HttpAuthConfig, HttpAuthError, HttpAuthLayer, MtlsConfig, MtlsPeerVerified};
pub use server::{
    HttpServerConfig, LoadbenchMcpServer, McpServerError, build_http_router, serve_http, serve_rw,
    serve_stdio,
};
