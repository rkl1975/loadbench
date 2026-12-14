//! Workload lifecycle execution: `setup`, periodic `auth.refresh_interval` via `arc-swap`,
//! and best-effort `teardown` bounded by `timeouts.graceful_stop` with two-stage `SIGINT`.
//!
//! Integration tests for this module live in
//! `crates/loadbench-core/tests/integration/runner_integration.rs` and
//! `crates/loadbench-core/tests/integration/auth_token_integration.rs`.

mod auth;
mod compile;
mod compile_protocols;
mod render;
mod shutdown;
mod types;

pub use auth::{AuthRefresher, start_auth_refresh};
pub use render::{
    evaluate_compiled_checks, evaluate_compiled_checks_with_protocol,
    evaluate_compiled_grpc_checks, evaluate_compiled_grpc_stream_checks,
    evaluate_compiled_sse_checks, evaluate_compiled_ws_checks,
    evaluate_compiled_ws_subscription_checks, execute_compiled_step, extract_from_response,
    extract_from_response_partial, join_target_and_path,
};
pub(crate) use render::{header_map_to_pairs, is_full_url};
pub use shutdown::{ShutdownSignal, TeardownReport, new_shared_vars, run_setup, run_teardown};
pub use types::{
    CompiledCheck, CompiledExtractSource, CompiledExtractor, CompiledGraphQlWs, CompiledStep,
    CompiledStepKind, GraphQlSubscription, LifecycleError, SharedVars, WsFramePayload,
};
