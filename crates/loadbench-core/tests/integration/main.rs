//! Consolidated integration test harness for `loadbench-core`.
//!
//! Keeps `bench_harness` and `proptest_invariants` as standalone targets while
//! linking all other core integration suites into a single test binary.

#[cfg(feature = "protocols")]
mod support;

mod auth_token_integration;
mod deny_toml_parity;
#[cfg(feature = "object-store")]
mod feeder_shard_core;
mod find_limit_integration;
#[cfg(feature = "protocols")]
mod graphql_subscription_integration;
#[cfg(feature = "protocols")]
mod grpc_integration;
#[cfg(feature = "protocols")]
mod grpc_runner_integration;
#[cfg(feature = "protocols")]
mod grpc_streaming_integration;
#[cfg(feature = "http3")]
mod h3_integration;
#[cfg(feature = "http3")]
mod h3_runner_integration;
#[cfg(feature = "llm")]
mod llm_agentic_integration;
#[cfg(feature = "llm")]
mod llm_cost_integration;
#[cfg(feature = "llm")]
mod llm_crosswire_integration;
#[cfg(feature = "llm")]
mod llm_integration;
#[cfg(feature = "llm")]
mod llm_mcp_tool_integration;
#[cfg(feature = "llm")]
mod llm_prompt_integration;
#[cfg(feature = "llm")]
mod llm_runner_integration;
#[cfg(feature = "llm")]
mod llm_tool_handlers_integration;
#[cfg(feature = "protocols")]
mod mixed_runner_integration;
#[cfg(feature = "object-store")]
mod object_store_auth_integration;
mod pacer_control;
#[cfg(feature = "protocols")]
mod protocols_integration;
mod runner_auth_wasm_integration;
mod runner_integration;
#[cfg(feature = "scripting")]
mod scripting_runner_integration;
mod sigv4_vectors;
#[cfg(feature = "telemetry")]
mod telemetry_runner_integration;
mod transport_auth_integration;
mod transport_integration;
#[cfg(feature = "wasm-hooks")]
mod wasm_hook_adversarial;
#[cfg(feature = "wasm-hooks")]
mod wasm_hook_integration;
#[cfg(feature = "protocols")]
mod ws_sse_runner_integration;
