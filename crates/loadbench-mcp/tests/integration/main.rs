//! Consolidated integration test harness for `loadbench-mcp`.

mod common;

mod auth_jail;
#[cfg(feature = "llm")]
mod llm_budget_integration;
#[cfg(feature = "llm")]
mod llm_external;
#[cfg(feature = "llm")]
mod llm_framing;
mod mcp_integration;
mod object_store_jail;
mod sandbox_hooks;
mod sandbox_jail;
mod sandbox_object_store;
#[cfg(feature = "telemetry")]
mod sandbox_telemetry_ssrf;
mod tools_dispatch;
#[cfg(feature = "wasm-hooks")]
mod wasm_rhai_bypass;
#[cfg(feature = "wasm-hooks")]
mod wasm_sandbox;
