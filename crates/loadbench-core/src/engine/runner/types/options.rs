//! Optional configuration overrides and builders for [`ScenarioRunner`](super::super::ScenarioRunner).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::engine::lifecycle::SharedVars;
use crate::safety::SsrfPolicy;

/// Optional configuration overrides for constructing a [`ScenarioRunner`](super::super::ScenarioRunner).
#[derive(Clone)]
pub struct RunnerOptions {
    /// Pre-loaded gRPC [`DescriptorPool`](prost_reflect::DescriptorPool)
    /// (e.g. compiled via `cap_std` in MCP mode or `ProtoBundle` in cluster workers).
    #[cfg(feature = "protocols")]
    pub grpc_descriptor_pool: Option<prost_reflect::DescriptorPool>,
    /// Optional SSRF policy for telemetry collector endpoints (Swarm Note N1: derived strictly
    /// from `OperatorPolicy::allow_hosts` + `OperatorPolicy::cidrs`, never `spec.safety.allow_hosts`).
    /// When `None`, falls back to `effective_policy.cidrs` with `allow_hosts: Vec::new()`.
    pub telemetry_ssrf_policy: Option<SsrfPolicy>,
    /// Whether `telemetry.metrics_server` is permitted (`true` by default; `false` in MCP sandbox).
    pub allow_metrics_server: bool,
    /// Whether telemetry export/metrics server compilation is enabled (`true` by default; `false` on cluster workers).
    pub allow_telemetry_export: bool,
    /// Whether Rhai scripting hooks are permitted (`true` by default; `false` in MCP sandbox).
    pub allow_scripting: bool,
    /// Whether WASM hooks (`wasm_path` / `wasm_inline`) are permitted (`true` by default;
    /// `false` in the MCP sandbox unless `--allow-wasm`). Independent of `allow_scripting`.
    pub allow_wasm: bool,
    /// Pre-loaded `.wasm` hook modules keyed by the spec's `wasm_path` string (MCP jail reads or
    /// cluster `StreamWasmBundle`). When `Some`, `wasm_path` hooks never read the filesystem and
    /// any path missing from the map is an error.
    pub preloaded_wasm_modules: Option<Arc<BTreeMap<String, Arc<[u8]>>>>,
    /// Optional operator ceiling on `hooks.max_operations`.
    pub max_hook_operations: Option<u64>,
    /// Optional cap on pooled gRPC client connections per worker slice.
    pub max_grpc_connections: Option<usize>,
    /// Optional cap on pooled WebSocket client connections per worker slice.
    pub max_ws_connections: Option<usize>,
    /// Optional pre-seeded lock-free [`SharedVars`] (e.g. cluster worker `WorkerSecretStore::shared_vars`).
    pub shared_vars: Option<SharedVars>,
    /// Source for auth secret files (JWT keys, mTLS PEMs, SA keys). MCP mode pre-loads jailed
    /// bytes and forbids filesystem reads (ADR-0015).
    pub secret_files: crate::engine::secret_files::SecretFileSource,
    /// Pre-loaded mTLS client cert & key PEM bytes (cluster worker mode via `SecretSet`).
    pub preloaded_client_cert_pem: Option<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)>,
    /// Skip spawning the mTLS file watcher / SIGHUP task (cluster worker mode).
    pub disable_cert_watcher: bool,
    /// Filtered environment lookup for AWS credential resolution (`auth.aws_sigv4` and
    /// object-store feeders). `None` defaults to process environment.
    pub aws_env: Option<crate::transport::aws_credentials::EnvLookup>,
    /// Cluster worker feeder shards keyed by feeder name (M9 #151). A feeder listed here is
    /// opened with [`Feeder::open_shard`](crate::feeders::Feeder::open_shard) (only its `[byte_start, byte_end)` slice is read);
    /// every other feeder opens in full. Naming a feeder absent from the spec is an error.
    pub feeder_shards: BTreeMap<String, crate::feeders::FeederShard>,
    /// Pre-loaded immutable local feeder byte snapshots keyed by feeder name (ADR-0022).
    /// When `Some`, non-remote feeders must exist in this map and never touch the filesystem.
    pub preloaded_feeder_bytes: Option<BTreeMap<String, crate::feeders::PreloadedFeederBytes>>,
    /// Secret file source for feeder `object_store.credentials_file` reads only (cluster
    /// workers pre-load coordinator-sent contents so they never read their own filesystem).
    /// `None` = use [`Self::secret_files`].
    pub feeder_secret_files: Option<crate::engine::secret_files::SecretFileSource>,
    /// Shared LLM cost ledger (#120), e.g. one ledger across every `run --repeat` iteration so the
    /// `--max-cost-usd` budget is cumulative. When `None` the runner creates its own ledger from
    /// `EffectivePolicy::max_estimated_cost_usd`.
    #[cfg(feature = "llm")]
    pub cost_ledger: Option<Arc<crate::safety::CostLedger>>,
    /// Whether zero-work phases (e.g. `vus: 0`, `rate: 0`, `max_in_flight: Some(0)`, or `0`
    /// gRPC/WS connections) should sleep for `schedule.duration()` (cancellable on shutdown)
    /// instead of skipping immediately (`false` by default; enabled on cluster workers so
    /// multi-phase timelines remain synchronized across workers).
    pub sleep_zero_work_phases: bool,
}

impl std::fmt::Debug for RunnerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("RunnerOptions");
        #[cfg(feature = "protocols")]
        s.field(
            "has_grpc_descriptor_pool",
            &self.grpc_descriptor_pool.is_some(),
        );
        s.field("telemetry_ssrf_policy", &self.telemetry_ssrf_policy)
            .field("allow_metrics_server", &self.allow_metrics_server)
            .field("allow_telemetry_export", &self.allow_telemetry_export)
            .field("allow_scripting", &self.allow_scripting)
            .field("allow_wasm", &self.allow_wasm)
            .field(
                "preloaded_wasm_modules",
                &self.preloaded_wasm_modules.as_ref().map(|m| m.len()),
            )
            .field("max_hook_operations", &self.max_hook_operations)
            .field("max_grpc_connections", &self.max_grpc_connections)
            .field("max_ws_connections", &self.max_ws_connections)
            .field("has_shared_vars", &self.shared_vars.is_some())
            .field("secret_files", &self.secret_files)
            .field(
                "has_preloaded_client_cert_pem",
                &self.preloaded_client_cert_pem.is_some(),
            )
            .field("disable_cert_watcher", &self.disable_cert_watcher)
            .field("has_aws_env", &self.aws_env.is_some())
            .field("feeder_shards", &self.feeder_shards)
            .field(
                "preloaded_feeder_bytes",
                &self
                    .preloaded_feeder_bytes
                    .as_ref()
                    .map(|m| m.keys().collect::<Vec<_>>()),
            )
            .field("feeder_secret_files", &self.feeder_secret_files)
            .field("sleep_zero_work_phases", &self.sleep_zero_work_phases);
        #[cfg(feature = "llm")]
        s.field("has_cost_ledger", &self.cost_ledger.is_some());
        s.finish()
    }
}

impl Default for RunnerOptions {
    fn default() -> Self {
        Self {
            #[cfg(feature = "protocols")]
            grpc_descriptor_pool: None,
            telemetry_ssrf_policy: None,
            allow_metrics_server: true,
            allow_telemetry_export: true,
            allow_scripting: true,
            allow_wasm: true,
            preloaded_wasm_modules: None,
            max_hook_operations: None,
            max_grpc_connections: None,
            max_ws_connections: None,
            shared_vars: None,
            secret_files: crate::engine::secret_files::SecretFileSource::filesystem(),
            preloaded_client_cert_pem: None,
            disable_cert_watcher: false,
            aws_env: None,
            feeder_shards: BTreeMap::new(),
            preloaded_feeder_bytes: None,
            feeder_secret_files: None,
            #[cfg(feature = "llm")]
            cost_ledger: None,
            sleep_zero_work_phases: false,
        }
    }
}

impl RunnerOptions {
    /// Set whether zero-work phases sleep for `schedule.duration()` instead of fast-skipping.
    #[must_use]
    pub const fn with_sleep_zero_work_phases(mut self, enabled: bool) -> Self {
        self.sleep_zero_work_phases = enabled;
        self
    }

    /// Set the telemetry collector SSRF policy (Swarm Note N1).
    #[must_use]
    pub fn with_telemetry_ssrf_policy(mut self, policy: SsrfPolicy) -> Self {
        self.telemetry_ssrf_policy = Some(policy);
        self
    }

    /// Control whether `telemetry.metrics_server` is permitted.
    #[must_use]
    pub const fn with_allow_metrics_server(mut self, allow: bool) -> Self {
        self.allow_metrics_server = allow;
        self
    }

    /// Control whether telemetry export (`RemoteWriteExporter`/`OtlpExporter`/`MetricsServer`) is enabled.
    #[must_use]
    pub const fn with_allow_telemetry_export(mut self, allow: bool) -> Self {
        self.allow_telemetry_export = allow;
        self
    }

    /// Control whether Rhai scripting hooks are permitted.
    #[must_use]
    pub const fn with_allow_scripting(mut self, allow: bool) -> Self {
        self.allow_scripting = allow;
        self
    }

    /// Control whether WASM hooks are permitted (independent of Rhai `allow_scripting`).
    #[must_use]
    pub const fn with_allow_wasm(mut self, allow: bool) -> Self {
        self.allow_wasm = allow;
        self
    }

    /// Install pre-loaded `.wasm` modules keyed by `wasm_path`; forbids filesystem reads of
    /// `wasm_path` hooks (MCP mode, cluster workers).
    #[must_use]
    pub fn with_preloaded_wasm_modules(mut self, modules: BTreeMap<String, Arc<[u8]>>) -> Self {
        self.preloaded_wasm_modules = Some(Arc::new(modules));
        self
    }

    /// Set [`RunnerOptions::feeder_secret_files`] (feeder `credentials_file` reads only).
    #[must_use]
    pub fn with_feeder_secret_files(
        mut self,
        files: crate::engine::secret_files::SecretFileSource,
    ) -> Self {
        self.feeder_secret_files = Some(files);
        self
    }

    /// Install cluster worker feeder shards keyed by feeder name (M9 #151); see
    /// [`RunnerOptions::feeder_shards`].
    #[must_use]
    pub fn with_feeder_shards(
        mut self,
        shards: BTreeMap<String, crate::feeders::FeederShard>,
    ) -> Self {
        self.feeder_shards = shards;
        self
    }

    /// Install pre-loaded local feeder byte snapshots keyed by feeder name (ADR-0022).
    /// When set, non-remote feeders must come exclusively from this map and never read disk.
    #[must_use]
    // allow-public-api: consumed by loadbench-cluster strict operator asset boundary (#403)
    pub fn with_preloaded_feeder_bytes(
        mut self,
        feeders: BTreeMap<String, crate::feeders::PreloadedFeederBytes>,
    ) -> Self {
        self.preloaded_feeder_bytes = Some(feeders);
        self
    }

    /// Set an optional ceiling on `hooks.max_operations`.
    #[must_use]
    pub const fn with_max_hook_operations(mut self, cap: u64) -> Self {
        self.max_hook_operations = Some(cap);
        self
    }

    /// Cap the number of pooled gRPC client slots per runner without altering `calls_per_connection`.
    #[must_use]
    pub const fn with_max_grpc_connections(mut self, max: usize) -> Self {
        self.max_grpc_connections = Some(max);
        self
    }

    /// Cap the number of pooled WebSocket client slots per runner.
    #[must_use]
    pub const fn with_max_ws_connections(mut self, max: usize) -> Self {
        self.max_ws_connections = Some(max);
        self
    }

    /// Share an LLM [`CostLedger`](crate::safety::CostLedger) across runners (#120).
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn with_cost_ledger(mut self, ledger: Arc<crate::safety::CostLedger>) -> Self {
        self.cost_ledger = Some(ledger);
        self
    }

    /// Provide an external lock-free [`SharedVars`] handle (e.g. updated by cluster `SecretSetUpdate`).
    #[must_use]
    pub fn with_shared_vars(mut self, shared_vars: SharedVars) -> Self {
        self.shared_vars = Some(shared_vars);
        self
    }

    /// Serve auth secret files only from pre-loaded (jailed) bytes, forbidding filesystem reads
    /// (MCP mode; `path -> bytes` keyed by the spec's path string).
    #[must_use]
    pub fn with_preloaded_secret_files(
        mut self,
        files: std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Self {
        self.secret_files = crate::engine::secret_files::SecretFileSource::preloaded(files);
        self
    }

    /// Install pre-loaded mTLS client certificate & key PEM bytes (cluster worker mode via
    /// `SecretSet`). Automatically disables the filesystem cert watcher.
    #[must_use]
    pub fn with_preloaded_client_cert_pem(
        mut self,
        cert_pem: Vec<u8>,
        key_pem: zeroize::Zeroizing<Vec<u8>>,
    ) -> Self {
        self.preloaded_client_cert_pem = Some((cert_pem, key_pem));
        self.disable_cert_watcher = true;
        self
    }

    /// Control whether the mTLS client-certificate file watcher is skipped.
    #[must_use]
    pub const fn with_disable_cert_watcher(mut self, disable: bool) -> Self {
        self.disable_cert_watcher = disable;
        self
    }

    /// Set a filtered environment lookup for AWS credential resolution (`auth.aws_sigv4` and
    /// object-store feeders), preventing ambient process-env reads (e.g. MCP sandbox / cluster
    /// workers).
    #[must_use]
    pub fn with_aws_env(mut self, env: crate::transport::aws_credentials::EnvLookup) -> Self {
        self.aws_env = Some(env);
        self
    }
}
