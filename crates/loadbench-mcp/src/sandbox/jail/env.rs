use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use loadbench_core::config::EnvLookup;
use loadbench_core::safety::Redactor;

/// Allowlist-enforcing [`EnvLookup`] that never inherits ambient cloud credentials
/// (`AWS_*`, `GCP_*`, `AZURE_*`, or any other variable) unless explicitly listed in `--env-allow`.
#[derive(Debug, Clone)]
pub struct SandboxEnv {
    allowlist: BTreeSet<String>,
    override_vars: Option<BTreeMap<String, String>>,
}

impl SandboxEnv {
    /// Create a [`SandboxEnv`] backed by the process environment, filtered strictly by `allowlist`.
    #[must_use]
    pub fn from_process(allowlist: BTreeSet<String>) -> Self {
        Self {
            allowlist,
            override_vars: None,
        }
    }

    /// Create a [`SandboxEnv`] backed by an explicit map (for deterministic unit tests),
    /// filtered strictly by `allowlist`.
    #[must_use]
    // allow-public-api: used by fuzz_mcp_sandbox, integration tests, and loadbench-scripting tests
    pub fn from_map(allowlist: BTreeSet<String>, vars: BTreeMap<String, String>) -> Self {
        Self {
            allowlist,
            override_vars: Some(vars),
        }
    }

    /// Return the configured allowlist.
    #[must_use]
    pub fn allowlist(&self) -> &BTreeSet<String> {
        &self.allowlist
    }

    /// Build a [`Redactor`] seeded with allowlisted secrets (and ambient process secrets
    /// for defense-in-depth scrubbing of any error strings).
    #[must_use]
    pub fn build_redactor(&self) -> Redactor {
        let redactor = Redactor::new();
        if let Some(vars) = &self.override_vars {
            redactor.add_env_secrets(vars.iter().map(|(k, v)| (k.clone(), v.clone())));
        } else {
            redactor.add_env_secrets(std::env::vars());
        }
        redactor
    }

    /// Return an allowlist-filtered [`loadbench_core::transport::aws_credentials::EnvLookup`]
    /// backed by this sandbox environment (un-allowlisted process variables return `None`).
    #[must_use]
    pub fn env_lookup(&self) -> loadbench_core::transport::aws_credentials::EnvLookup {
        let env = self.clone();
        Arc::new(move |name| <Self as EnvLookup>::get(&env, name))
    }
}

impl EnvLookup for SandboxEnv {
    fn get(&self, name: &str) -> Option<String> {
        if !self.allowlist.contains(name) {
            return None;
        }
        match &self.override_vars {
            Some(vars) => vars.get(name).cloned(),
            None => std::env::var(name).ok(),
        }
    }
}
