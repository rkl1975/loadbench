//! MCP security sandbox: `cap-std` workspace jail, `--env-allow` isolation,
//! `--policy` intersection & `scale_load` clamping, capability gating
//! (`setup`/`teardown`, `rhai`, remote `object_store` URIs), and untrusted response body framing.

use loadbench_core::config::ConfigError;
use loadbench_core::feeders::FeederError;
use loadbench_core::safety::SafetyPolicyError;
use thiserror::Error;

mod fence;
mod hooks;
mod jail;
mod spec_validation;
mod ssrf;
#[cfg(test)]
mod tests;

pub(crate) use fence::frame_untrusted_error;
pub use fence::{
    UntrustedResponseBody, escape_untrusted_fence, frame_error_records,
    frame_untrusted_response_body,
};
pub use hooks::MAX_JAILED_WASM_BYTES;
pub use jail::{MAX_JAILED_READ_BYTES, SandboxEnv, WorkspaceJail};
pub use spec_validation::{
    ClampedRate, McpRunBudget, McpSandbox, McpSandboxConfig, ValidatedMcpSpec,
};

/// Errors raised by the MCP sandbox during validation, path jailing, or execution setup.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("failed to open MCP workspace root '{path}': {source}")]
    WorkspaceOpen {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("sandbox path violation for '{path}': {reason}")]
    PathTraversal { path: String, reason: String },
    #[error("jailed file '{path}' exceeds maximum allowed size ({max_bytes} bytes)")]
    FileTooLarge { path: String, max_bytes: usize },
    #[error("remote object_store URI '{0}' is disabled in MCP mode")]
    ObjectStoreDisabled(String),
    #[error("rhai scripting hooks are rejected in MCP mode")]
    RhaiDisabled,
    /// Hooks need both runtimes and neither `--allow-rhai` nor `--allow-wasm` is set.
    #[error(
        "rhai and wasm hooks are both rejected in MCP mode; enable with --allow-rhai and --allow-wasm"
    )]
    RhaiAndWasmDisabled,
    /// WASM hook values (`wasm_path` / `wasm_inline`) without `--allow-wasm`.
    #[error("wasm hooks are rejected in MCP mode (McpSandboxRejected); enable with --allow-wasm")]
    WasmDisabled,
    /// A WASM hook module failed structural inspection (start fn, non-`loadbench` imports,
    /// memory / table limits, size). Never contains module bytes.
    #[error("wasm hook module rejected by MCP sandbox at {path}: {reason}")]
    WasmModuleRejected { path: String, reason: String },
    #[error("setup and teardown blocks are disabled in MCP mode unless explicitly allowlisted")]
    SetupTeardownDisabled,
    #[error("telemetry.metrics_server is disabled in MCP mode unless explicitly allowlisted")]
    MetricsServerDisabled,
    #[error(
        "replay preserve_auth: true is rejected in MCP mode: recorded credentials are always stripped"
    )]
    ReplayPreserveAuthRejected,
    #[error(
        "replay replay_recorded_hosts: true is rejected in MCP mode: recorded URLs are always rebased onto the target"
    )]
    ReplayRecordedHostsRejected,
    #[error("telemetry collector URL rejected by MCP SSRF policy: {0}")]
    TelemetrySsrf(String),
    #[error(
        "LLM cost budget exhausted for this MCP session: {spent_nano_usd} nano-USD of the \
         {cap_nano_usd} nano-USD --max-cost-usd / max_estimated_cost_usd cap is spent or held by \
         running tests"
    )]
    LlmBudgetExhausted {
        cap_nano_usd: u64,
        spent_nano_usd: u64,
    },
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Policy(#[from] SafetyPolicyError),
    #[error("YAML parse error: {0}")]
    YamlParse(String),
    #[error(transparent)]
    Feeder(#[from] FeederError),
    #[cfg(feature = "protocols")]
    #[error(transparent)]
    Protocol(#[from] loadbench_core::protocols::ProtocolError),
}
