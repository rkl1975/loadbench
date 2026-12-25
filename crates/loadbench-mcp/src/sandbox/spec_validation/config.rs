use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use loadbench_core::config::{self, ValidatedSpec};
use loadbench_core::safety::{CostLedger, EffectivePolicy, OperatorPolicy};
use serde::{Deserialize, Serialize};

use crate::sandbox::{SandboxEnv, SandboxError, WorkspaceJail};

/// Configuration for [`McpSandbox`].
#[derive(Debug, Clone)]
pub struct McpSandboxConfig {
    /// Root directory under which all spec file reads are jailed via `cap-std`.
    pub workspace_root: PathBuf,
    /// Immutable operator safety policy (`--policy` intersected with CLI overrides).
    pub operator_policy: OperatorPolicy,
    /// Explicit environment variable allowlist (`--env-allow`). Empty by default.
    pub env_allow: BTreeSet<String>,
    /// Allow `setup` and `teardown` blocks in MCP specs (default `false`).
    pub allow_setup_teardown: bool,
    /// Allow `rhai` scripting hooks in MCP specs (default `false`).
    pub allow_rhai: bool,
    /// Allow WASM hooks (`wasm_path` / `wasm_inline`) in MCP specs (default `false`,
    /// `--allow-wasm`). Independent of `allow_rhai`: with only `allow_wasm`, Rhai hook values
    /// (bare strings, `script`, `path`) are still rejected.
    pub allow_wasm: bool,
    /// Allow remote `object_store` URIs in MCP specs (default `false`).
    pub allow_object_store: bool,
    /// Allow `telemetry.metrics_server` in MCP specs (default `false`).
    pub allow_metrics_server: bool,
    /// Allow LLM requests (`kind: llm`, `sse.profile`, `sse.llm`, `sse.agentic_loop`) to
    /// non-loopback hosts (default `false`, `--allow-external-llm`, M6 #121). Even when `true`,
    /// an operator `max_estimated_cost_usd` cap (`--max-cost-usd` / `--policy`) and a literal
    /// `max_tokens` on every external LLM request are mandatory.
    pub allow_external_llm: bool,
}

impl Default for McpSandboxConfig {
    fn default() -> Self {
        Self {
            workspace_root: PathBuf::from("."),
            operator_policy: OperatorPolicy::default(),
            env_allow: BTreeSet::new(),
            allow_setup_teardown: false,
            allow_rhai: false,
            allow_wasm: false,
            allow_object_store: false,
            allow_metrics_server: false,
            allow_external_llm: false,
        }
    }
}

/// Result of validating a spec inside [`McpSandbox`].
#[derive(Debug, Clone)]
pub struct ValidatedMcpSpec {
    pub validated: ValidatedSpec,
    pub effective_policy: EffectivePolicy,
}

/// Result of clamping a `scale_load` request against `operator_policy ∩ spec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClampedRate {
    pub requested_rate: u64,
    pub applied_rate: u64,
    pub clamped: bool,
    pub policy_max_rps: Option<u64>,
}

/// Enforces all MCP security boundaries: `cap-std` workspace jail, `--env-allow`,
/// `--policy` intersection, `scale_load` clamping, and capability gating.
#[derive(Debug, Clone)]
pub struct McpSandbox {
    pub(in crate::sandbox) config: McpSandboxConfig,
    pub(in crate::sandbox) jail: WorkspaceJail,
    pub(in crate::sandbox) env: SandboxEnv,
    /// Session-wide LLM cost ledger (#181): every `run_test` / `find_limit` invocation reserves
    /// its budget from here, so the operator's `--max-cost-usd` / policy `max_estimated_cost_usd`
    /// cap bounds the cumulative spend of the whole MCP server session. `None` without a cap.
    pub(super) session_cost: Option<Arc<CostLedger>>,
}

impl McpSandbox {
    /// Construct a new [`McpSandbox`] from [`McpSandboxConfig`].
    pub fn new(config: McpSandboxConfig) -> Result<Self, SandboxError> {
        let env = SandboxEnv::from_process(config.env_allow.clone());
        Self::with_env(config, env)
    }

    /// Construct a new [`McpSandbox`] with an explicit [`SandboxEnv`] (useful for deterministic tests).
    pub fn with_env(config: McpSandboxConfig, env: SandboxEnv) -> Result<Self, SandboxError> {
        let jail = WorkspaceJail::open(&config.workspace_root)?;
        let session_cost = config
            .operator_policy
            .max_estimated_cost_usd
            .map(|cap| Arc::new(CostLedger::new(Some(cap))));
        Ok(Self {
            config,
            jail,
            env,
            session_cost,
        })
    }

    /// Access the sandbox configuration.
    #[must_use]
    pub fn config(&self) -> &McpSandboxConfig {
        &self.config
    }

    /// Access the `cap-std` workspace jail.
    #[must_use]
    pub fn jail(&self) -> &WorkspaceJail {
        &self.jail
    }

    /// Access the allowlist-filtered environment lookup.
    #[must_use]
    pub fn env(&self) -> &SandboxEnv {
        &self.env
    }

    /// Return an allowlist-filtered [`loadbench_core::transport::aws_credentials::EnvLookup`]
    /// for AWS credential providers (`auth.aws_sigv4` and `object_store` feeders).
    #[must_use]
    pub fn env_lookup(&self) -> loadbench_core::transport::aws_credentials::EnvLookup {
        self.env.env_lookup()
    }

    /// Reject the replay switches MCP never allows (`preserve_auth`, `replay_recorded_hosts`).
    pub fn reject_replay_unsafe_switches(
        preserve_auth: bool,
        replay_recorded_hosts: bool,
    ) -> Result<(), SandboxError> {
        if preserve_auth {
            return Err(SandboxError::ReplayPreserveAuthRejected);
        }
        if replay_recorded_hosts {
            return Err(SandboxError::ReplayRecordedHostsRejected);
        }
        Ok(())
    }

    /// Effective operator policy for tools that carry no spec `safety` block (`replay`).
    #[must_use]
    pub fn operator_effective_policy(&self) -> EffectivePolicy {
        let mut effective = self
            .config
            .operator_policy
            .intersect(&config::SafetyConfig::default());
        effective.operator_managed = true;
        effective
    }

    /// Clamp a requested `scale_load` RPS value to `operator_policy ∩ spec`.
    #[must_use]
    pub fn clamp_rate(
        &self,
        effective_policy: &EffectivePolicy,
        requested_rate: u64,
    ) -> ClampedRate {
        let policy_max_rps = match (
            self.config.operator_policy.max_rps,
            effective_policy.max_rps,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let applied_rate = match policy_max_rps {
            Some(max) => requested_rate.min(max),
            None => requested_rate,
        };
        ClampedRate {
            requested_rate,
            applied_rate,
            clamped: applied_rate < requested_rate,
            policy_max_rps,
        }
    }
}
