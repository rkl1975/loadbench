//! Sandboxed MCP server (`loadbench mcp`) over `stdio` and Streamable HTTP.

pub const CRATE_NAME: &str = "loadbench-mcp";

pub mod http_auth;
pub mod sandbox;
pub mod server;
pub mod tools;

pub use http_auth::{HttpAuthConfig, HttpAuthError, HttpAuthLayer, MtlsConfig, MtlsPeerVerified};
pub use sandbox::{
    ClampedRate, MAX_JAILED_READ_BYTES, McpRunBudget, McpSandbox, McpSandboxConfig, SandboxEnv,
    SandboxError, UntrustedResponseBody, ValidatedMcpSpec, WorkspaceJail, escape_untrusted_fence,
    frame_error_records, frame_untrusted_response_body,
};
pub use server::{
    HttpServerConfig, LoadbenchMcpServer, McpServerError, build_http_router, serve_http, serve_rw,
    serve_stdio,
};
pub use tools::{RunRegistry, RunStatus, all_tools, dispatch_tool, get_tool_by_name};
