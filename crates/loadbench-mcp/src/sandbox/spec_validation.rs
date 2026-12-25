//! MCP sandbox core types, policy intersection, budget reservation, and YAML/JSON spec validation.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use loadbench_core::config::{self, ConfigError, EnvOptions, MAX_YAML_BYTES, Spec, ValidatedSpec};
use loadbench_core::feeders::is_remote_uri;
use loadbench_core::safety::cost::request_max_tokens;
use loadbench_core::safety::{
    CostLedger, CostReservation, EffectivePolicy, LlmDialTarget, OperatorPolicy, is_loopback_url,
    llm_dial_targets, plan_llm_costs, ssrf_policy_for_telemetry, ssrf_policy_from_effective,
};
use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use serde::{Deserialize, Serialize};

use super::hooks::HookScanCtx;
use super::ssrf::{has_http_scheme, validate_remote_feeder_url, validate_telemetry_endpoint};
use super::{MAX_JAILED_READ_BYTES, SandboxEnv, SandboxError, WorkspaceJail};

const JAILED_PATH_KEYS: &[&str] = &[
    "baseline_path",
    "ca_cert",
    "ca_bundle",
    "client_cert",
    "client_key",
    "cert",
    "key",
    "multipart_file",
    "file_path",
    "proto_files",
    "descriptor_set",
    // M9 (ADR-0015): auth / object-store credential files, read only via the jail.
    "private_key_path",
    "web_identity_token_file",
    "credentials_file",
    // M9 #155: `.wasm` hook modules, pre-loaded via the jail (`--allow-wasm` only).
    "wasm_path",
];

const JAILED_DIR_KEYS: &[&str] = &["include_paths"];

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
    pub(super) config: McpSandboxConfig,
    pub(super) jail: WorkspaceJail,
    pub(super) env: SandboxEnv,
    /// Session-wide LLM cost ledger (#181): every `run_test` / `find_limit` invocation reserves
    /// its budget from here, so the operator's `--max-cost-usd` / policy `max_estimated_cost_usd`
    /// cap bounds the cumulative spend of the whole MCP server session. `None` without a cap.
    session_cost: Option<Arc<CostLedger>>,
}

/// One MCP tool invocation's slice of the session LLM budget (#181).
///
/// The run gets its own [`CostLedger`] capped at the granted amount (attach it with
/// `RunnerOptions::with_cost_ledger`). When the hold is dropped — after the run finishes, or
/// immediately if the runner never starts — the session ledger is settled with the run's settled
/// spend plus any still-outstanding reservations (conservative, never clamped to the grant, so an
/// overspending run is charged in full), refunding the rest.
#[derive(Debug)]
pub struct McpRunBudget {
    session: Arc<CostLedger>,
    reservation: Option<CostReservation>,
    run_ledger: Arc<CostLedger>,
}

impl McpRunBudget {
    /// Per-run ledger capped at [`Self::granted_nano_usd`].
    #[must_use]
    pub fn ledger(&self) -> &Arc<CostLedger> {
        &self.run_ledger
    }

    /// nano-USD granted to this run from the session budget.
    #[must_use]
    pub fn granted_nano_usd(&self) -> u64 {
        self.reservation.map_or(0, |r| r.nano_usd)
    }
}

impl Drop for McpRunBudget {
    fn drop(&mut self) {
        if let Some(reservation) = self.reservation.take() {
            let run = self.run_ledger.snapshot();
            // Never clamp to the grant: a run can settle above its reservation (server `usage`
            // above the `char/4` prompt estimate), and that money is spent. Charging the real
            // amount keeps the session ledger honest so later invocations get less (and the
            // session breaker trips) instead of re-granting budget that was already spent.
            let used = run
                .estimated_cost_nano_usd
                .saturating_add(run.reserved_nano_usd);
            self.session.settle(reservation, used);
        }
    }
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

    /// Session-wide LLM cost ledger (`None` when no operator cost cap is configured).
    #[must_use]
    // allow-public-api: used by llm_budget_integration and loadbench-cli mcp_tests
    pub fn session_cost_ledger(&self) -> Option<&Arc<CostLedger>> {
        self.session_cost.as_ref()
    }

    /// Reserve this invocation's share of the session LLM budget (#181).
    ///
    /// Returns `Ok(None)` when no operator cost cap is configured or `spec` has no LLM steps.
    /// Otherwise grants `min(effective cap, session remaining)` nano-USD, narrows
    /// `effective.max_estimated_cost_usd` to the grant, and returns the hold whose per-run ledger
    /// the runner must use. Fails with [`SandboxError::LlmBudgetExhausted`] when the session
    /// budget is fully spent or held by concurrently running tests.
    pub fn reserve_llm_run_budget(
        &self,
        spec: &Spec,
        effective: &mut EffectivePolicy,
    ) -> Result<Option<McpRunBudget>, SandboxError> {
        let Some(session) = &self.session_cost else {
            return Ok(None);
        };
        // A spec without LLM steps spends nothing; a pricing / max_tokens error is reported by
        // runner construction with its precise instance path.
        match plan_llm_costs(spec, effective) {
            Ok(plan) if !plan.is_empty() => {}
            _ => return Ok(None),
        }
        let want = effective.max_estimated_cost_usd.unwrap_or(u64::MAX);
        let reservation = session.reserve_up_to(want).map_err(|e| {
            let s = session.snapshot();
            SandboxError::LlmBudgetExhausted {
                cap_nano_usd: e.cap_nano_usd,
                spent_nano_usd: s
                    .estimated_cost_nano_usd
                    .saturating_add(s.reserved_nano_usd),
            }
        })?;
        effective.max_estimated_cost_usd = Some(reservation.nano_usd);
        Ok(Some(McpRunBudget {
            session: Arc::clone(session),
            run_ledger: Arc::new(CostLedger::new(Some(reservation.nano_usd))),
            reservation: Some(reservation),
        }))
    }

    #[cfg(test)]
    pub(crate) fn reserve_test_budget(&self, want: u64) -> Result<McpRunBudget, SandboxError> {
        let session = self
            .session_cost
            .as_ref()
            .expect("session_cost must be configured");
        let reservation = session.reserve_up_to(want).map_err(|e| {
            let s = session.snapshot();
            SandboxError::LlmBudgetExhausted {
                cap_nano_usd: e.cap_nano_usd,
                spent_nano_usd: s
                    .estimated_cost_nano_usd
                    .saturating_add(s.reserved_nano_usd),
            }
        })?;
        Ok(McpRunBudget {
            session: Arc::clone(session),
            run_ledger: Arc::new(CostLedger::new(Some(reservation.nano_usd))),
            reservation: Some(reservation),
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

    /// Validate a `loadbench.yaml` string under all MCP sandbox rules.
    pub fn validate_spec_yaml(
        &self,
        spec_yaml: &str,
        allow_unresolved_env: bool,
    ) -> Result<ValidatedMcpSpec, SandboxError> {
        self.preflight_yaml_scan(spec_yaml)?;

        let validated = config::validate_str_with_env(
            spec_yaml,
            &self.env,
            EnvOptions {
                allow_unresolved_env,
            },
        )?;

        self.enforce_document_capabilities(
            &validated.document.value,
            validated.has_unresolved_env,
        )?;

        let mut effective_policy = if let Some(spec) = &validated.spec {
            self.enforce_spec_capabilities(spec, validated.has_unresolved_env)?;
            self.enforce_external_llm(&llm_dial_targets(spec))?;
            self.config.operator_policy.intersect(&spec.safety)
        } else {
            self.enforce_external_llm(&document_llm_dial_targets(&validated.document.value))?;
            let doc_safety = safety_config_from_document(&validated.document.value);
            self.config.operator_policy.intersect(&doc_safety)
        };
        // The MCP sandbox is always operator-managed (D5): under an active cost cap every LLM
        // request needs a literal `max_tokens`, and spec pricing is floored at operator rates.
        effective_policy.operator_managed = true;

        Ok(ValidatedMcpSpec {
            validated,
            effective_policy,
        })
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

    /// M6 #121 `allow_external_llm` guardrail. Every LLM request site that dials a non-loopback
    /// host (anything but `canonicalize_ip(ip).is_loopback()` / `localhost`; templated or
    /// unparseable URLs fail closed) requires, in order:
    ///
    /// 1. `allow_external_llm` (`loadbench mcp --allow-external-llm`);
    /// 2. an operator `max_estimated_cost_usd` cap (`--max-cost-usd` or `--policy`): the cap
    ///    must come from the operator, not from the (untrusted) MCP caller's spec;
    /// 3. a literal `max_tokens` (or provider equivalent) so the worst case can be reserved.
    ///
    /// Violations are [`ConfigError::SemanticValidation`] (exit `3` semantics). Loopback targets
    /// (local Ollama / vLLM) are unaffected.
    fn enforce_external_llm(&self, targets: &[LlmDialTarget]) -> Result<(), SandboxError> {
        for target in targets.iter().filter(|t| !t.loopback) {
            let host = url::Url::parse(&target.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "<templated or unparseable URL>".to_string());
            if !self.config.allow_external_llm {
                return Err(ConfigError::SemanticValidation {
                    instance_path: target.instance_path.clone(),
                    message: format!(
                        "LLM request targets non-loopback host '{host}': external LLM endpoints \
                         are disabled in MCP mode; the operator must start `loadbench mcp` with \
                         --allow-external-llm and --max-cost-usd (only loopback LLM servers are \
                         allowed by default)"
                    ),
                }
                .into());
            }
            if self.config.operator_policy.max_estimated_cost_usd.is_none() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: target.instance_path.clone(),
                    message: format!(
                        "LLM request targets non-loopback host '{host}': --allow-external-llm \
                         requires an operator max_estimated_cost_usd cap (--max-cost-usd or \
                         --policy); a spec-level safety.max_estimated_cost_usd is not enough"
                    ),
                }
                .into());
            }
            if target.max_tokens.is_none() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: target.max_tokens_path.clone(),
                    message: format!(
                        "LLM request to non-loopback host '{host}' must set a literal \
                         `max_tokens` (or the provider equivalent) in MCP mode so its worst-case \
                         cost can be reserved before dialing"
                    ),
                }
                .into());
            }
        }
        Ok(())
    }

    fn enforce_spec_capabilities(
        &self,
        spec: &Spec,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        if !self.config.allow_setup_teardown
            && (!spec.setup.is_empty() || !spec.teardown.is_empty())
        {
            return Err(SandboxError::SetupTeardownDisabled);
        }

        self.check_hook_runtimes(spec)?;

        if self.config.allow_rhai {
            self.validate_spec_hook_paths(spec)?;
        }

        if self.config.allow_wasm {
            self.validate_spec_wasm_modules(spec, has_unresolved_env)?;
        }

        let feeder_ssrf =
            ssrf_policy_from_effective(&self.config.operator_policy.intersect(&spec.safety));
        for cfg in spec.feeders.values() {
            if is_remote_uri(&cfg.path) {
                if !self.config.allow_object_store {
                    return Err(SandboxError::ObjectStoreDisabled(cfg.path.clone()));
                }
                if has_http_scheme(&cfg.path) {
                    validate_remote_feeder_url(&cfg.path, &feeder_ssrf, has_unresolved_env)?;
                }
                if let Some(endpoint) = cfg
                    .object_store
                    .as_ref()
                    .and_then(|o| o.endpoint_url.as_deref())
                {
                    validate_remote_feeder_url(endpoint, &feeder_ssrf, has_unresolved_env)?;
                }
            } else {
                self.jail.validate_readable(&cfg.path, false)?;
            }
            if let Some(cred) = cfg
                .object_store
                .as_ref()
                .and_then(|o| o.credentials_file.as_deref())
                && !(has_unresolved_env && cred.contains("${"))
            {
                self.jail.validate_readable(cred, false)?;
            }
        }

        if let Some(grpc) = &spec.grpc {
            for path in &grpc.proto_files {
                self.jail.validate_readable_capped(
                    path,
                    self.config.allow_object_store,
                    MAX_JAILED_READ_BYTES,
                )?;
            }
            for inc in &grpc.include_paths {
                self.jail
                    .validate_dir_readable(inc, self.config.allow_object_store)?;
            }
            if let Some(desc) = &grpc.descriptor_set {
                self.jail.validate_readable_capped(
                    desc,
                    self.config.allow_object_store,
                    MAX_JAILED_READ_BYTES,
                )?;
            }
        }

        if let Some(tel) = &spec.telemetry {
            if !self.config.allow_metrics_server && tel.metrics_server.is_some() {
                return Err(SandboxError::MetricsServerDisabled);
            }
            let tel_policy = ssrf_policy_for_telemetry(&self.config.operator_policy);
            let redactor = self.env.build_redactor();
            if let Some(ms) = &tel.metrics_server
                && let Some(tok) = &ms.auth_token
            {
                redactor.add_global_secret(tok);
            }
            if let Some(rw) = &tel.prometheus_remote_write {
                for val in rw.headers.values() {
                    redactor.add_header_secret(val);
                }
                validate_telemetry_endpoint(
                    &rw.endpoint,
                    &tel_policy,
                    &redactor,
                    has_unresolved_env,
                )?;
            }
            if let Some(otlp) = &tel.otlp {
                for val in otlp.headers.values() {
                    redactor.add_header_secret(val);
                }
                validate_telemetry_endpoint(
                    &otlp.endpoint,
                    &tel_policy,
                    &redactor,
                    has_unresolved_env,
                )?;
            }
        }

        Ok(())
    }

    fn enforce_document_capabilities(
        &self,
        doc: &serde_json::Value,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        if !self.config.allow_setup_teardown {
            let has_setup = doc
                .get("setup")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            let has_teardown = doc
                .get("teardown")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            if has_setup || has_teardown {
                return Err(SandboxError::SetupTeardownDisabled);
            }
        }

        if let Some(replay) = doc.get("replay").and_then(serde_json::Value::as_object) {
            let flag = |key: &str| {
                replay
                    .get(key)
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            };
            Self::reject_replay_unsafe_switches(
                flag("preserve_auth"),
                flag("replay_recorded_hosts"),
            )?;
            if let Some(source) = replay.get("source").and_then(serde_json::Value::as_str) {
                self.jail_replay_source(source)?;
            }
        }

        if let Some(feeders) = doc.get("feeders").and_then(serde_json::Value::as_object) {
            let doc_safety = safety_config_from_document(doc);
            let doc_ssrf =
                ssrf_policy_from_effective(&self.config.operator_policy.intersect(&doc_safety));
            for cfg in feeders.values() {
                if let Some(path) = cfg.get("path").and_then(serde_json::Value::as_str) {
                    if is_remote_uri(path) {
                        if !self.config.allow_object_store {
                            return Err(SandboxError::ObjectStoreDisabled(path.to_string()));
                        }
                        if has_http_scheme(path) {
                            validate_remote_feeder_url(path, &doc_ssrf, has_unresolved_env)?;
                        }
                    } else {
                        self.jail.validate_readable(path, false)?;
                    }
                }
                if let Some(os) = cfg
                    .get("object_store")
                    .and_then(serde_json::Value::as_object)
                {
                    if self.config.allow_object_store
                        && let Some(endpoint) =
                            os.get("endpoint_url").and_then(serde_json::Value::as_str)
                    {
                        validate_remote_feeder_url(endpoint, &doc_ssrf, has_unresolved_env)?;
                    }
                    if let Some(cred_path) = os
                        .get("credentials_file")
                        .and_then(serde_json::Value::as_str)
                        && !(has_unresolved_env && cred_path.contains("${"))
                    {
                        self.jail.validate_readable(cred_path, false)?;
                    }
                }
            }
        }

        if let Some(tel) = doc.get("telemetry").filter(|v| !v.is_null()) {
            if !self.config.allow_metrics_server
                && tel.get("metrics_server").is_some_and(|v| !v.is_null())
            {
                return Err(SandboxError::MetricsServerDisabled);
            }
            let tel_policy = ssrf_policy_for_telemetry(&self.config.operator_policy);
            let redactor = self.env.build_redactor();
            if let Some(tok) = tel
                .get("metrics_server")
                .and_then(|v| v.get("auth_token"))
                .and_then(serde_json::Value::as_str)
            {
                redactor.add_global_secret(tok);
            }
            for section in ["prometheus_remote_write", "otlp"] {
                if let Some(cfg) = tel.get(section).filter(|v| !v.is_null()) {
                    if let Some(hdrs) = cfg.get("headers").and_then(serde_json::Value::as_object) {
                        for val in hdrs.values().filter_map(serde_json::Value::as_str) {
                            redactor.add_header_secret(val);
                        }
                    }
                    if let Some(endpoint) = cfg.get("endpoint").and_then(serde_json::Value::as_str)
                    {
                        validate_telemetry_endpoint(
                            endpoint,
                            &tel_policy,
                            &redactor,
                            has_unresolved_env,
                        )?;
                    }
                }
            }
        }

        self.scan_json_value_with_ctx(doc, HookScanCtx::None, has_unresolved_env)?;
        if self.config.allow_wasm {
            self.validate_document_wasm_modules(doc, has_unresolved_env)?;
        }
        Ok(())
    }

    fn scan_json_value_with_ctx(
        &self,
        value: &serde_json::Value,
        hook_ctx: HookScanCtx,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        match value {
            serde_json::Value::Object(map) => {
                for (key, v) in map {
                    let key_lower = key.to_ascii_lowercase();
                    if key_lower == "hooks" {
                        self.check_json_hooks_block(v)?;
                    }
                    self.check_hook_key(&key_lower, hook_ctx)?;
                    if hook_ctx == HookScanCtx::InHooksObject
                        && (key_lower == "before_request" || key_lower == "after_response")
                    {
                        self.check_json_hook_value(v)?;
                    }
                    if JAILED_PATH_KEYS.contains(&key_lower.as_str()) {
                        if key_lower == "wasm_path" {
                            self.validate_json_file_paths_capped_for_wasm(v, has_unresolved_env)?;
                        } else if matches!(key_lower.as_str(), "proto_files" | "descriptor_set") {
                            self.validate_json_file_paths_capped(v, MAX_JAILED_READ_BYTES)?;
                        } else {
                            self.validate_json_file_paths(v)?;
                        }
                    }
                    if JAILED_DIR_KEYS.contains(&key_lower.as_str()) {
                        self.validate_json_dir_paths(v)?;
                    }
                    // Swarm Note N2: never add "path" globally to JAILED_PATH_KEYS;
                    // context-scope WorkspaceJail::open_file strictly to hooks.*.path.
                    if self.config.allow_rhai
                        && hook_ctx == HookScanCtx::InHookSourceObject
                        && key_lower == "path"
                        && let Some(path_val) = v.as_str()
                    {
                        self.jail.validate_readable_capped(
                            path_val,
                            self.config.allow_object_store,
                            MAX_YAML_BYTES,
                        )?;
                    }

                    let next_ctx = if key_lower == "hooks" {
                        HookScanCtx::InHooksObject
                    } else if hook_ctx == HookScanCtx::InHooksObject
                        && (key_lower == "before_request" || key_lower == "after_response")
                    {
                        HookScanCtx::InHookSourceObject
                    } else {
                        HookScanCtx::None
                    };
                    self.scan_json_value_with_ctx(v, next_ctx, has_unresolved_env)?;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    self.scan_json_value_with_ctx(item, HookScanCtx::None, has_unresolved_env)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn validate_json_file_paths(&self, value: &serde_json::Value) -> Result<(), SandboxError> {
        match value {
            serde_json::Value::String(path_val) => self
                .jail
                .validate_readable(path_val, self.config.allow_object_store),
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(path_val) = item.as_str() {
                        self.jail
                            .validate_readable(path_val, self.config.allow_object_store)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn validate_json_file_paths_capped(
        &self,
        value: &serde_json::Value,
        max_bytes: usize,
    ) -> Result<(), SandboxError> {
        match value {
            serde_json::Value::String(path_val) => self.jail.validate_readable_capped(
                path_val,
                self.config.allow_object_store,
                max_bytes,
            ),
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(path_val) = item.as_str() {
                        self.jail.validate_readable_capped(
                            path_val,
                            self.config.allow_object_store,
                            max_bytes,
                        )?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn validate_json_dir_paths(&self, value: &serde_json::Value) -> Result<(), SandboxError> {
        match value {
            serde_json::Value::String(dir_val) => self
                .jail
                .validate_dir_readable(dir_val, self.config.allow_object_store),
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(dir_val) = item.as_str() {
                        self.jail
                            .validate_dir_readable(dir_val, self.config.allow_object_store)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn preflight_yaml_scan(&self, spec_yaml: &str) -> Result<(), SandboxError> {
        if spec_yaml.len() > MAX_YAML_BYTES {
            return Err(SandboxError::Config(ConfigError::InputTooLarge {
                max_bytes: MAX_YAML_BYTES,
                actual_bytes: spec_yaml.len(),
            }));
        }

        let docs = MarkedYaml::load_from_str(spec_yaml)
            .map_err(|e| SandboxError::YamlParse(e.to_string()))?;
        if docs.len() != 1 {
            return Err(SandboxError::Config(ConfigError::DocumentCount(docs.len())));
        }

        self.scan_yaml_node(&docs[0])
    }

    fn scan_yaml_node(&self, node: &MarkedYaml<'_>) -> Result<(), SandboxError> {
        self.scan_yaml_node_ctx(node, HookScanCtx::None)
    }

    fn scan_yaml_node_ctx(
        &self,
        node: &MarkedYaml<'_>,
        hook_ctx: HookScanCtx,
    ) -> Result<(), SandboxError> {
        match &node.data {
            YamlData::Mapping(map) => {
                for (k, v) in map {
                    let mut next_ctx = HookScanCtx::None;
                    if let YamlData::Value(Scalar::String(key)) = &k.data {
                        let key_lower = key.to_ascii_lowercase();
                        if key_lower == "hooks" {
                            self.check_yaml_hooks_block(v)?;
                        }
                        self.check_hook_key(&key_lower, hook_ctx)?;
                        if key_lower == "hooks" {
                            next_ctx = HookScanCtx::InHooksObject;
                        } else if hook_ctx == HookScanCtx::InHooksObject
                            && (key_lower == "before_request" || key_lower == "after_response")
                        {
                            self.check_yaml_hook_value(v)?;
                            next_ctx = HookScanCtx::InHookSourceObject;
                        }
                    }
                    self.scan_yaml_node_ctx(v, next_ctx)?;
                }
            }
            YamlData::Sequence(items) => {
                for item in items {
                    self.scan_yaml_node_ctx(item, HookScanCtx::None)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// JSON-document form of [`llm_dial_targets`], used when `validate_spec` runs with
/// `allow_unresolved_env` and no typed [`Spec`] is available. Unresolved `${VAR}` URLs are not
/// loopback, so the guardrail fails closed on them.
fn document_llm_dial_targets(doc: &serde_json::Value) -> Vec<LlmDialTarget> {
    use serde_json::Value;
    let kind_llm = doc.get("kind").and_then(Value::as_str) == Some("llm");
    let spec_target = doc.get("target").and_then(Value::as_str).unwrap_or("");
    let mut steps: Vec<(String, &Value)> = Vec::new();
    for key in ["setup", "teardown"] {
        for (idx, step) in doc
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            steps.push((format!("/{key}/{idx}"), step));
        }
    }
    if let Some(step) = doc.get("auth").and_then(|a| a.get("step")) {
        steps.push(("/auth/step".to_string(), step));
    }
    for (sc_idx, sc) in doc
        .get("scenarios")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        for (st_idx, step) in sc
            .get("steps")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            steps.push((format!("/scenarios/{sc_idx}/steps/{st_idx}"), step));
        }
    }

    let present = |v: &Value, key: &str| v.get(key).is_some_and(|x| !x.is_null());
    steps
        .into_iter()
        .filter_map(|(path, step)| {
            let sse = step.get("sse").filter(|v| v.is_object())?;
            let is_llm = kind_llm
                || present(sse, "profile")
                || present(sse, "llm")
                || present(sse, "agentic_loop");
            if !is_llm {
                return None;
            }
            let sse_path = sse.get("path").and_then(Value::as_str).unwrap_or("");
            // Mirrors core `step_dial_url` (review round 2, finding 5): a case-insensitive
            // absolute scheme, or a templated path that does not start with '/', is itself the
            // dial URL (templated => never loopback, fail closed).
            let is_absolute = ["http://", "https://"].iter().any(|prefix| {
                sse_path
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            });
            let is_templated = sse_path.contains("{{") || sse_path.contains("${");
            let url = if is_absolute || (is_templated && !sse_path.starts_with('/')) {
                sse_path
            } else {
                step.get("target")
                    .and_then(Value::as_str)
                    .unwrap_or(spec_target)
            };
            let (max_tokens, max_tokens_path) =
                if let Some(llm) = sse.get("llm").filter(|v| !v.is_null()) {
                    (
                        llm.get("max_tokens").and_then(Value::as_u64),
                        format!("{path}/sse/llm/max_tokens"),
                    )
                } else {
                    let body = sse
                        .get("json")
                        .filter(|v| !v.is_null())
                        .cloned()
                        .or_else(|| {
                            sse.get("body")
                                .and_then(Value::as_str)
                                .and_then(|b| serde_json::from_str::<Value>(b).ok())
                        });
                    (
                        body.as_ref().and_then(request_max_tokens),
                        format!("{path}/sse/json"),
                    )
                };
            Some(LlmDialTarget {
                loopback: is_loopback_url(url),
                url: url.to_string(),
                max_tokens,
                max_tokens_path,
                instance_path: path,
            })
        })
        .collect()
}

fn safety_config_from_document(doc: &serde_json::Value) -> loadbench_core::config::SafetyConfig {
    let mut safety = loadbench_core::config::SafetyConfig::default();
    let Some(obj) = doc.get("safety").and_then(serde_json::Value::as_object) else {
        return safety;
    };
    if let Some(hosts) = obj.get("allow_hosts").and_then(serde_json::Value::as_array) {
        safety.allow_hosts = hosts
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
    }
    if let Some(max_rps) = obj.get("max_rps").and_then(serde_json::Value::as_u64) {
        safety.max_rps = Some(max_rps);
    }
    if let Some(max_in_flight) = obj.get("max_in_flight").and_then(serde_json::Value::as_u64) {
        safety.max_in_flight = Some(max_in_flight);
    }
    if let Some(abort_on_val) = obj.get("abort_on")
        && let Ok(abort_on) =
            serde_json::from_value::<loadbench_core::config::AbortOnConfig>(abort_on_val.clone())
    {
        safety.abort_on = Some(abort_on);
    }
    if let Some(usd) = obj
        .get("max_estimated_cost_usd")
        .and_then(serde_json::Value::as_f64)
        && let Ok(nano) = loadbench_core::safety::usd_to_nano(usd)
    {
        safety.max_estimated_cost_usd = Some(nano);
    }
    safety
}
