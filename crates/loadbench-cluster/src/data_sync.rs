//! Cluster data synchronization:
//! - Coordinator-side `setup` / `teardown` / `auth.refresh_interval` orchestration
//!   propagating secrets via [`SecretSet`] into worker `arc-swap` taint sets.
//! - `<= 1 MB` chunked gRPC feeder bundle streaming (`--max-bundle-bytes` default 50 MB,
//!   rejecting `> 50 MB` local files without shared/object storage with exit code `3`).
//! - `per_vu` `global_vu_offset` assignment across workers.
//! - `unique` dynamic batch leasing with crashed-lease quarantine.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use loadbench_core::config::{
    AuthConfig, ConfigError, HooksConfig, MAX_YAML_BYTES, RhaiScriptSource, Spec, StepConfig,
};
use loadbench_core::engine::lifecycle::{
    AuthRefresher, LifecycleError, SharedVars, ShutdownSignal, TeardownReport, new_shared_vars,
    run_setup, run_teardown, start_auth_refresh,
};
use loadbench_core::feeders::TemplateContext;
use loadbench_core::safety::{Redactor, SsrfPolicy, is_sensitive_field_name};
use loadbench_core::transport::TransportPool;
use ring::digest::{Context as DigestContext, SHA256};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::coordinator::WorkerSlice;
use crate::pb;

/// Default maximum local feeder bundle size (`50 MB`).
pub const DEFAULT_MAX_BUNDLE_BYTES: u64 = 50 * 1024 * 1024;

/// Maximum gRPC feeder bundle chunk size (`1 MB`).
pub const MAX_FEEDER_CHUNK_BYTES: usize = 1024 * 1024;

/// Maximum inline `ProtoBundle` size embedded directly in `StartRunCommand` (`1 MB`).
pub const MAX_PROTO_INLINE_BYTES: usize = MAX_FEEDER_CHUNK_BYTES;

/// Deterministic CLI exit code for pre-flight rejections (e.g. `> 50 MB` local feeder).
pub const EXIT_CODE_PREFLIGHT_REJECTED: u8 = 3;

/// Internal `SecretSet` key carrying the coordinator-streamed mTLS client certificate chain PEM (`H1`).
pub const SECRET_KEY_MTLS_CLIENT_CERT_PEM: &str = "__loadbench_mtls_client_cert_pem";
/// Internal `SecretSet` key carrying the coordinator-streamed mTLS client private key PEM (`H1`).
pub const SECRET_KEY_MTLS_CLIENT_KEY_PEM: &str = "__loadbench_mtls_client_key_pem";
/// Internal `SecretSet` key carrying static AWS SigV4 `access_key_id` (`H4`).
pub const SECRET_KEY_AWS_ACCESS_KEY_ID: &str = "__loadbench_aws_access_key_id";
/// Internal `SecretSet` key carrying static AWS SigV4 `secret_access_key` (`H4`).
pub const SECRET_KEY_AWS_SECRET_ACCESS_KEY: &str = "__loadbench_aws_secret_access_key";
/// Internal `SecretSet` key carrying static AWS SigV4 `session_token` (`H4`).
pub const SECRET_KEY_AWS_SESSION_TOKEN: &str = "__loadbench_aws_session_token";
/// Internal `SecretSet` key carrying preloaded AWS `web_identity_token_file` contents (`H4`).
pub const SECRET_KEY_AWS_WEB_IDENTITY_TOKEN: &str = "__loadbench_aws_web_identity_token";

/// Errors raised during cluster data synchronization, bundle streaming, or lifecycle orchestration.
#[derive(Debug, Error)]
pub enum DataSyncError {
    #[error(
        "local feeder '{path}' is {size_bytes} bytes, exceeding --max-bundle-bytes ({max_bytes} bytes) without shared/object storage"
    )]
    BundleTooLarge {
        path: String,
        size_bytes: u64,
        max_bytes: u64,
    },

    #[error("feeder chunk {chunk_index} size {size_bytes} exceeds 1 MB limit ({max_bytes})")]
    ChunkTooLarge {
        chunk_index: u64,
        size_bytes: usize,
        max_bytes: usize,
    },

    #[error("unexpected chunk index {actual}, expected {expected}")]
    UnexpectedChunkIndex { expected: u64, actual: u64 },

    #[error("feeder bundle SHA-256 mismatch: expected '{expected}', got '{actual}'")]
    BundleChecksumMismatch { expected: String, actual: String },

    #[error("incomplete feeder bundle: received {received} bytes, expected {expected} bytes")]
    IncompleteBundle { received: u64, expected: u64 },

    #[error("lifecycle error: {0}")]
    Lifecycle(#[from] LifecycleError),

    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid data sync configuration: {0}")]
    InvalidConfig(String),
}

impl DataSyncError {
    /// Deterministic CLI exit code for this error (`3` for pre-flight rejections, `4` otherwise).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::BundleTooLarge { .. } | Self::InvalidConfig(_) => EXIT_CODE_PREFLIGHT_REJECTED,
            _ => 4,
        }
    }
}

/// A single variable/secret entry propagated from coordinator `setup`/`auth` to workers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEntry {
    pub name: String,
    pub value: String,
    pub is_secret: bool,
}

impl SecretEntry {
    /// Returns `true` if this entry should be treated as a secret taint.
    #[must_use]
    pub fn should_taint(&self) -> bool {
        self.is_secret || is_sensitive_field_name(&self.name)
    }
}

impl fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEntry")
            .field("name", &self.name)
            .field(
                "value",
                if self.should_taint() {
                    &"[REDACTED]"
                } else {
                    &self.value
                },
            )
            .field("is_secret", &self.is_secret)
            .finish()
    }
}

/// Versioned snapshot of coordinator `setup` / `auth` variables and secrets.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSet {
    pub version: u64,
    pub entries: Vec<SecretEntry>,
    #[serde(default)]
    pub taint_secrets: Vec<String>,
}

impl fmt::Debug for SecretSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSet")
            .field("version", &self.version)
            .field("entries", &self.entries)
            .field(
                "taint_secrets",
                &format!("[{} redacted secrets]", self.taint_secrets.len()),
            )
            .finish()
    }
}

impl SecretSet {
    /// Create a new [`SecretSet`] with the given monotonic `version` and `entries`.
    #[must_use]
    pub fn new(version: u64, entries: Vec<SecretEntry>) -> Self {
        Self {
            version,
            entries,
            taint_secrets: Vec::new(),
        }
    }

    /// Attach additional resolved env-var taint secrets (never exposed in `SharedVars`).
    #[must_use]
    pub fn with_taint_secrets(mut self, secrets: Vec<String>) -> Self {
        self.taint_secrets = secrets;
        self
    }

    /// Build a [`SecretSet`] from a [`TemplateContext`] and a set of known secret variable names.
    #[must_use]
    pub fn from_template_context(
        version: u64,
        ctx: &TemplateContext,
        secret_keys: &BTreeSet<String>,
    ) -> Self {
        let entries = ctx
            .iter()
            .map(|(name, value)| SecretEntry {
                name: name.to_string(),
                value: value.to_string(),
                is_secret: secret_keys.contains(name) || is_sensitive_field_name(name),
            })
            .collect();
        Self {
            version,
            entries,
            taint_secrets: Vec::new(),
        }
    }

    /// Materialize a [`TemplateContext`] containing all entries in this [`SecretSet`].
    #[must_use]
    pub fn to_template_context(&self) -> TemplateContext {
        let mut ctx = TemplateContext::new();
        for entry in &self.entries {
            ctx.insert(entry.name.clone(), entry.value.clone());
        }
        ctx
    }

    /// Iterate over all secret values that must be registered in worker taint sets.
    pub fn secret_values(&self) -> impl Iterator<Item = &str> {
        self.entries
            .iter()
            .filter(|e| e.should_taint())
            .map(|e| e.value.as_str())
            .chain(self.taint_secrets.iter().map(String::as_str))
    }

    /// Convert to protobuf [`pb::SecretSetUpdate`].
    #[must_use]
    pub fn to_proto(&self) -> pb::SecretSetUpdate {
        pb::SecretSetUpdate {
            version: self.version,
            entries: self
                .entries
                .iter()
                .map(|e| pb::SecretEntry {
                    name: e.name.clone(),
                    value: e.value.clone(),
                    is_secret: e.is_secret,
                })
                .collect(),
            taint_secrets: self.taint_secrets.clone(),
        }
    }

    /// Construct from protobuf [`pb::SecretSetUpdate`].
    #[must_use]
    pub fn from_proto(msg: &pb::SecretSetUpdate) -> Self {
        Self {
            version: msg.version,
            entries: msg
                .entries
                .iter()
                .map(|e| SecretEntry {
                    name: e.name.clone(),
                    value: e.value.clone(),
                    is_secret: e.is_secret,
                })
                .collect(),
            taint_secrets: msg.taint_secrets.clone(),
        }
    }
}

fn json_contains_secret(val: &serde_json::Value, secret: &str) -> bool {
    match val {
        serde_json::Value::String(s) => s.contains(secret),
        serde_json::Value::Array(arr) => arr.iter().any(|v| json_contains_secret(v, secret)),
        serde_json::Value::Object(map) => map.values().any(|v| json_contains_secret(v, secret)),
        _ => false,
    }
}

/// Collect worker-side `auth.aws_sigv4` static credentials and preloaded
/// `web_identity_token_file` contents from the original unstripped [`AuthConfig`] on the
/// coordinator, registering every secret with `redactor`.
///
/// Returns [`SecretEntry`] items (`is_secret: true`) ready to seed a [`SecretSet`] before
/// `AuthConfig::worker_side` strips them from `worker_spec` (`H4`).
pub fn collect_aws_sigv4_secret_entries(
    auth: &AuthConfig,
    secret_files: &loadbench_core::engine::secret_files::SecretFileSource,
    redactor: &Redactor,
) -> Result<Vec<SecretEntry>, DataSyncError> {
    let mut entries = Vec::new();
    let Some(aws) = &auth.aws_sigv4 else {
        return Ok(entries);
    };
    if let Some(k) = aws.access_key_id.as_deref()
        && !k.is_empty()
    {
        redactor.add_global_secret(k);
        entries.push(SecretEntry {
            name: SECRET_KEY_AWS_ACCESS_KEY_ID.to_string(),
            value: k.to_string(),
            is_secret: true,
        });
    }
    if let Some(s) = aws.secret_access_key.as_deref()
        && !s.is_empty()
    {
        redactor.add_global_secret(s);
        entries.push(SecretEntry {
            name: SECRET_KEY_AWS_SECRET_ACCESS_KEY.to_string(),
            value: s.to_string(),
            is_secret: true,
        });
    }
    if let Some(t) = aws.session_token.as_deref()
        && !t.is_empty()
    {
        redactor.add_global_secret(t);
        entries.push(SecretEntry {
            name: SECRET_KEY_AWS_SESSION_TOKEN.to_string(),
            value: t.to_string(),
            is_secret: true,
        });
    }
    if let Some(path) = aws.web_identity_token_file.as_deref()
        && path != loadbench_core::config::WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH
    {
        let bytes = secret_files.read(path).map_err(|e| {
            DataSyncError::InvalidConfig(format!(
                "auth.aws_sigv4.web_identity_token_file '{path}' could not be read by coordinator: {e}"
            ))
        })?;
        let token = std::str::from_utf8(&bytes).map_err(|_| {
            DataSyncError::InvalidConfig(format!(
                "auth.aws_sigv4.web_identity_token_file '{path}' is not valid UTF-8"
            ))
        })?;
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            redactor.add_global_secret(token);
            if trimmed != token {
                redactor.add_global_secret(trimmed);
            }
        }
        entries.push(SecretEntry {
            name: SECRET_KEY_AWS_WEB_IDENTITY_TOKEN.to_string(),
            value: token.to_string(),
            is_secret: true,
        });
    }
    Ok(entries)
}

/// Filter coordinator-resolved `${ENV_VAR}` secrets strictly to those (`>= MIN_TAINT_LEN`)
/// whose values appear inside the sanitized `worker_spec`, keeping coordinator-only
/// `telemetry`, `setup`, `teardown`, and `auth` credentials off workers.
#[must_use]
pub fn collect_worker_spec_secrets(worker_spec: &Spec, resolved_secrets: &[String]) -> Vec<String> {
    if resolved_secrets.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::to_value(worker_spec) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for secret in resolved_secrets {
        if secret.chars().count() < loadbench_core::safety::MIN_TAINT_LEN {
            continue;
        }
        if json_contains_secret(&val, secret) && seen.insert(secret.clone()) {
            out.push(secret.clone());
        }
    }
    out
}

/// Worker-side lock-free `arc-swap` secret & taint store synchronized with [`Redactor`].
#[derive(Clone)]
pub struct WorkerSecretStore {
    secret_set: Arc<ArcSwap<SecretSet>>,
    taint_values: Arc<ArcSwap<BTreeSet<String>>>,
    shared_vars: SharedVars,
    redactor: Redactor,
}

impl fmt::Debug for WorkerSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerSecretStore")
            .field("secret_set", &self.secret_set.load())
            .field("taint_values", &"<redacted>")
            .field("shared_vars", &"<redacted>")
            .field("redactor", &self.redactor)
            .finish()
    }
}

impl Default for WorkerSecretStore {
    fn default() -> Self {
        Self::new(Redactor::new())
    }
}

impl WorkerSecretStore {
    /// Create a new [`WorkerSecretStore`] backed by `redactor`.
    #[must_use]
    pub fn new(redactor: Redactor) -> Self {
        Self {
            secret_set: Arc::new(ArcSwap::from_pointee(SecretSet::default())),
            taint_values: Arc::new(ArcSwap::from_pointee(BTreeSet::new())),
            shared_vars: new_shared_vars(Default::default()),
            redactor,
        }
    }

    /// Atomically apply a newer [`SecretSet`] into the worker's `arc-swap` taint set,
    /// [`SharedVars`], and [`Redactor`].
    ///
    /// Returns `true` if the update was applied, or `false` if `next.version` is stale.
    pub fn apply_secret_set(&self, next: SecretSet) -> bool {
        let current = self.secret_set.load();
        if next.version < current.version
            || (next.version == current.version
                && **current == next
                && (next.version > 0 || !next.taint_secrets.is_empty()))
        {
            return false;
        }

        let mut next_taints = BTreeSet::new();
        for val in next.secret_values() {
            if !val.is_empty() {
                next_taints.insert(val.to_string());
                self.redactor.add_global_secret(val);
            }
        }
        let next_ctx = next.to_template_context();

        self.taint_values.store(Arc::new(next_taints));
        self.shared_vars.store(Arc::new(next_ctx));
        self.secret_set.store(Arc::new(next));
        true
    }

    /// Load the current [`SecretSet`] lock-free via `arc-swap`.
    #[must_use]
    pub fn current_secret_set(&self) -> Arc<SecretSet> {
        self.secret_set.load_full()
    }

    /// Load the current `arc-swap` taint value set lock-free.
    #[must_use]
    pub fn current_taints(&self) -> Arc<BTreeSet<String>> {
        self.taint_values.load_full()
    }

    /// Access the lock-free [`SharedVars`] (`Arc<ArcSwap<TemplateContext>>`).
    #[must_use]
    pub fn shared_vars(&self) -> &SharedVars {
        &self.shared_vars
    }

    /// Access the worker's [`Redactor`].
    #[must_use]
    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    /// Wipe the secret set, taint values, shared template vars, and the redactor's global
    /// taints (warm-pool worker reset, M8 #176). Returns the number of secret entries removed.
    pub fn clear(&self) -> usize {
        let previous = self.secret_set.swap(Arc::new(SecretSet::default()));
        self.taint_values.store(Arc::new(BTreeSet::new()));
        self.shared_vars.store(Arc::new(Default::default()));
        self.redactor.clear_global_secrets();
        previous.entries.len()
    }
}

/// Handle to the coordinator's background `auth.refresh_interval` and mTLS rotation propagation tasks.
pub struct CoordinatorAuthHandle {
    refresher: AuthRefresher,
    stop_tx: watch::Sender<bool>,
    watcher_handle: JoinHandle<()>,
    cert_watcher_handle: Option<JoinHandle<()>>,
}

impl CoordinatorAuthHandle {
    /// Stop the underlying `auth.refresh_interval` refresher, cert watcher, and propagation task.
    pub async fn stop(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.watcher_handle.await;
        if let Some(h) = self.cert_watcher_handle {
            let _ = h.await;
        }
        self.refresher.stop().await;
    }
}

/// Coordinator-side `setup` / `teardown` / `auth.refresh_interval` orchestrator.
///
/// Executes lifecycle steps once on the coordinator and produces versioned [`SecretSet`]
/// snapshots for propagation to workers.
pub struct CoordinatorLifecycleOrchestrator {
    target_base: String,
    pool: Arc<TransportPool>,
    ssrf_policy: Option<SsrfPolicy>,
    shared_vars: SharedVars,
    redactor: Redactor,
    secret_keys: Arc<Mutex<BTreeSet<String>>>,
    internal_secrets: Arc<Mutex<BTreeMap<String, String>>>,
    version: Arc<AtomicU64>,
}

impl CoordinatorLifecycleOrchestrator {
    /// Create a new coordinator lifecycle orchestrator.
    #[must_use]
    pub fn new(
        target_base: impl Into<String>,
        pool: Arc<TransportPool>,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
    ) -> Self {
        Self {
            target_base: target_base.into(),
            pool,
            ssrf_policy,
            shared_vars: new_shared_vars(Default::default()),
            redactor,
            secret_keys: Arc::new(Mutex::new(BTreeSet::new())),
            internal_secrets: Arc::new(Mutex::new(BTreeMap::new())),
            version: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Execute `setup` steps once on the coordinator and return the resulting [`SecretSet`].
    pub async fn run_setup_once(&self, setup: &[StepConfig]) -> Result<SecretSet, DataSyncError> {
        run_setup(
            setup,
            &self.target_base,
            &self.pool,
            self.ssrf_policy.as_ref(),
            &self.shared_vars,
            &self.redactor,
            None,
        )
        .await?;

        self.record_secret_keys_from_steps(setup).await;
        Ok(self.build_next_secret_set().await)
    }

    /// Start coordinator-side `auth.refresh_interval` / `mtls_client_rotation` / `aws_sigv4`
    /// secret preparation and invoke `on_update` immediately after the initial auth step and
    /// whenever `SharedVars` or mTLS client certificates refresh.
    pub async fn start_auth_refresh<F>(
        &self,
        auth: &AuthConfig,
        on_update: F,
    ) -> Result<CoordinatorAuthHandle, DataSyncError>
    where
        F: Fn(SecretSet) + Send + Sync + 'static,
    {
        if let Some(step) = &auth.step {
            self.record_secret_keys_from_steps(std::slice::from_ref(step))
                .await;
        }
        // OAuth2 / JWT access tokens are always secrets and stream to workers via SecretSet.
        {
            let mut keys = self.secret_keys.lock().await;
            if let Some(o) = &auth.oauth2_client_credentials {
                keys.insert(o.token_var().to_string());
            }
            if let Some(j) = &auth.jwt_assertion {
                keys.insert(j.token_var().to_string());
            }
        }

        let fs_sources = loadbench_core::engine::secret_files::SecretFileSource::filesystem();

        // H4: preload aws_sigv4 static credentials and web_identity_token_file bytes on the
        // coordinator so workers receive them via SecretSet instead of spec_yaml or host files.
        let aws_entries = collect_aws_sigv4_secret_entries(auth, &fs_sources, &self.redactor)?;
        if !aws_entries.is_empty() {
            let mut internal = self.internal_secrets.lock().await;
            for entry in aws_entries {
                internal.insert(entry.name, entry.value);
            }
        }

        // H1: preload and watch mtls_client_rotation PEMs on the coordinator so workers never
        // touch coordinator certificate paths and receive live updates via SecretSetUpdate.
        let cert_reloader_and_interval = if let Some(mtls_cfg) = &auth.mtls_client_rotation {
            let mtls_interval = mtls_cfg.refresh_interval_duration()?;
            let reloader = Arc::new(
                loadbench_core::transport::RotatingClientCert::from_files(
                    &mtls_cfg.client_cert,
                    &mtls_cfg.client_key,
                    fs_sources.clone(),
                )
                .map_err(|e| {
                    DataSyncError::InvalidConfig(self.redactor.scrub_str(&e.to_string()))
                })?,
            );
            let (cert_pem, key_pem) = reloader.current_pem().ok_or_else(|| {
                DataSyncError::InvalidConfig(
                    "mtls_client_rotation did not retain initial PEM bytes".to_string(),
                )
            })?;
            let cert_str = std::str::from_utf8(&cert_pem).map_err(|_| {
                DataSyncError::InvalidConfig(
                    "auth.mtls_client_rotation.client_cert is not valid UTF-8 PEM".to_string(),
                )
            })?;
            let key_str = std::str::from_utf8(&key_pem).map_err(|_| {
                DataSyncError::InvalidConfig(
                    "auth.mtls_client_rotation.client_key is not valid UTF-8 PEM".to_string(),
                )
            })?;
            self.redactor.add_global_secret(key_str);
            {
                let mut internal = self.internal_secrets.lock().await;
                internal.insert(
                    SECRET_KEY_MTLS_CLIENT_CERT_PEM.to_string(),
                    cert_str.to_string(),
                );
                internal.insert(
                    SECRET_KEY_MTLS_CLIENT_KEY_PEM.to_string(),
                    key_str.to_string(),
                );
            }
            Some((reloader, mtls_interval))
        } else {
            None
        };

        let refresher = start_auth_refresh(
            auth,
            &self.target_base,
            Arc::clone(&self.pool),
            self.ssrf_policy.clone(),
            Arc::clone(&self.shared_vars),
            self.redactor.clone(),
            &fs_sources,
        )
        .await?;

        let initial = self.build_next_secret_set().await;
        let on_update = Arc::new(on_update);
        on_update(initial.clone());

        let mut interval = auth
            .refresh_interval_duration()?
            .unwrap_or(Duration::from_secs(1));
        if let Some((_, mtls_interval)) = &cert_reloader_and_interval {
            interval = interval.min(*mtls_interval);
        }
        let poll_interval = (interval / 4)
            .max(Duration::from_millis(10))
            .min(Duration::from_millis(250));

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let cert_watcher_handle =
            cert_reloader_and_interval
                .as_ref()
                .and_then(|(reloader, mtls_interval)| {
                    reloader.spawn_watcher(*mtls_interval, stop_rx.clone())
                });
        let cert_reloader = cert_reloader_and_interval.map(|(r, _)| r);
        let mut last_cert_gen = cert_reloader.as_ref().map_or(0, |r| r.generation());

        let shared_vars = Arc::clone(&self.shared_vars);
        let secret_keys = Arc::clone(&self.secret_keys);
        let internal_secrets = Arc::clone(&self.internal_secrets);
        let redactor = self.redactor.clone();
        let version = Arc::clone(&self.version);
        let mut last_ctx = (*shared_vars.load_full()).clone();

        let watcher_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let current_ctx = (*shared_vars.load_full()).clone();
                        let ctx_changed = current_ctx != last_ctx;
                        let cert_changed = cert_reloader.as_ref().and_then(|r| {
                            let cur_gen = r.generation();
                            (cur_gen != last_cert_gen).then(|| (cur_gen, r.current_pem()))
                        });
                        if ctx_changed || cert_changed.is_some() {
                            if ctx_changed {
                                last_ctx = current_ctx.clone();
                            }
                            if let Some((next_gen, Some((cert_pem, key_pem)))) = cert_changed {
                                last_cert_gen = next_gen;
                                if let (Ok(cert_str), Ok(key_str)) =
                                    (std::str::from_utf8(&cert_pem), std::str::from_utf8(&key_pem))
                                {
                                    redactor.add_global_secret(key_str);
                                    let mut internal = internal_secrets.lock().await;
                                    internal.insert(
                                        SECRET_KEY_MTLS_CLIENT_CERT_PEM.to_string(),
                                        cert_str.to_string(),
                                    );
                                    internal.insert(
                                        SECRET_KEY_MTLS_CLIENT_KEY_PEM.to_string(),
                                        key_str.to_string(),
                                    );
                                }
                            } else if let Some((next_gen, None)) = cert_changed {
                                last_cert_gen = next_gen;
                            }
                            let keys = secret_keys.lock().await;
                            let internal = internal_secrets.lock().await;
                            let next_ver = version.fetch_add(1, Ordering::SeqCst) + 1;
                            let set = Self::build_secret_set_from_parts(
                                next_ver,
                                &current_ctx,
                                &keys,
                                &internal,
                            );
                            on_update(set);
                        }
                    }
                }
            }
        });

        Ok(CoordinatorAuthHandle {
            refresher,
            stop_tx,
            watcher_handle,
            cert_watcher_handle,
        })
    }

    /// Execute `teardown` steps once on the coordinator, bounded by `graceful_stop`.
    pub async fn run_teardown_once(
        &self,
        teardown: &[StepConfig],
        graceful_stop: Duration,
        signal: &ShutdownSignal,
    ) -> TeardownReport {
        run_teardown(
            teardown,
            &self.target_base,
            &self.pool,
            self.ssrf_policy.as_ref(),
            &self.shared_vars,
            &self.redactor,
            graceful_stop,
            signal,
        )
        .await
    }

    /// Snapshot the current [`SecretSet`] without incrementing the version.
    pub async fn current_secret_set(&self) -> SecretSet {
        let keys = self.secret_keys.lock().await;
        let internal = self.internal_secrets.lock().await;
        let ctx = self.shared_vars.load_full();
        Self::build_secret_set_from_parts(
            self.version.load(Ordering::SeqCst),
            &ctx,
            &keys,
            &internal,
        )
    }

    async fn record_secret_keys_from_steps(&self, steps: &[StepConfig]) {
        let mut keys = self.secret_keys.lock().await;
        for step in steps {
            for (var_name, extract) in &step.extract {
                if extract.is_secret(var_name) {
                    keys.insert(var_name.clone());
                }
            }
        }
    }

    async fn build_next_secret_set(&self) -> SecretSet {
        let keys = self.secret_keys.lock().await;
        let internal = self.internal_secrets.lock().await;
        let ctx = self.shared_vars.load_full();
        let next_ver = self.version.fetch_add(1, Ordering::SeqCst) + 1;
        Self::build_secret_set_from_parts(next_ver, &ctx, &keys, &internal)
    }

    fn build_secret_set_from_parts(
        version: u64,
        ctx: &TemplateContext,
        keys: &BTreeSet<String>,
        internal: &BTreeMap<String, String>,
    ) -> SecretSet {
        let mut set = SecretSet::from_template_context(version, ctx, keys);
        for (name, value) in internal {
            set.entries.push(SecretEntry {
                name: name.clone(),
                value: value.clone(),
                is_secret: true,
            });
        }
        set
    }
}

/// Returns `true` if `path_or_uri` refers to a remote/object-store URI rather than a local file.
#[must_use]
pub fn is_remote_feeder_uri(path_or_uri: &str) -> bool {
    let lower = path_or_uri.trim().to_ascii_lowercase();
    lower.starts_with("s3://")
        || lower.starts_with("gs://")
        || lower.starts_with("az://")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
}

/// Pre-flight check for local feeder bundle size against `--max-bundle-bytes` (default `50 MB`).
///
/// Rejects local files `> max_bundle_bytes` when `has_shared_storage` is `false`
/// with [`DataSyncError::BundleTooLarge`] (CLI exit code `3`).
pub fn validate_local_bundle_size(
    path: &Path,
    max_bundle_bytes: u64,
    has_shared_storage: bool,
) -> Result<u64, DataSyncError> {
    let path_str = path.to_string_lossy();
    if has_shared_storage || is_remote_feeder_uri(&path_str) {
        return Ok(0);
    }
    let meta = std::fs::metadata(path)?;
    let size_bytes = meta.len();
    if size_bytes > max_bundle_bytes {
        return Err(DataSyncError::BundleTooLarge {
            path: path_str.into_owned(),
            size_bytes,
            max_bytes: max_bundle_bytes,
        });
    }
    Ok(size_bytes)
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(bytes);
    let digest = ctx.finish();
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for b in digest.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// A local feeder bundle split into `<= 1 MB` chunks for gRPC streaming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeederBundle {
    pub feeder_name: String,
    pub file_name: String,
    pub total_bytes: u64,
    pub sha256_hex: String,
    pub chunks: Vec<Vec<u8>>,
}

impl FeederBundle {
    /// Split in-memory feeder `data` into `<= 1 MB` chunks, enforcing `max_bundle_bytes`
    /// when `has_shared_storage` is `false`.
    pub fn from_bytes(
        feeder_name: impl Into<String>,
        file_name: impl Into<String>,
        data: &[u8],
        max_bundle_bytes: u64,
        has_shared_storage: bool,
    ) -> Result<Self, DataSyncError> {
        let feeder_name = feeder_name.into();
        let file_name = file_name.into();
        let total_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if !has_shared_storage && total_bytes > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: file_name,
                size_bytes: total_bytes,
                max_bytes: max_bundle_bytes,
            });
        }

        let sha256_hex = sha256_hex(data);
        let chunks = if data.is_empty() {
            vec![Vec::new()]
        } else {
            data.chunks(MAX_FEEDER_CHUNK_BYTES)
                .map(|c| c.to_vec())
                .collect()
        };

        Ok(Self {
            feeder_name,
            file_name,
            total_bytes,
            sha256_hex,
            chunks,
        })
    }

    /// Read a local feeder file and split it into `<= 1 MB` chunks, rejecting files
    /// `> max_bundle_bytes` without shared/object storage.
    pub fn from_file(
        feeder_name: impl Into<String>,
        path: &Path,
        max_bundle_bytes: u64,
        has_shared_storage: bool,
    ) -> Result<Self, DataSyncError> {
        validate_local_bundle_size(path, max_bundle_bytes, has_shared_storage)?;
        let data = std::fs::read(path)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("feeder.dat")
            .to_string();
        Self::from_bytes(
            feeder_name,
            file_name,
            &data,
            max_bundle_bytes,
            has_shared_storage,
        )
    }

    /// Convert this bundle into protobuf [`pb::FeederBundleChunk`] messages (`<= 1 MB` each).
    #[must_use]
    pub fn to_proto_chunks(&self, run_id: &str) -> Vec<pb::FeederBundleChunk> {
        let total_chunks = u64::try_from(self.chunks.len()).unwrap_or(u64::MAX);
        self.chunks
            .iter()
            .enumerate()
            .map(|(idx, data)| {
                let chunk_index = u64::try_from(idx).unwrap_or(u64::MAX);
                pb::FeederBundleChunk {
                    run_id: run_id.to_string(),
                    feeder_name: self.feeder_name.clone(),
                    file_name: self.file_name.clone(),
                    chunk_index,
                    total_chunks,
                    total_bytes: self.total_bytes,
                    bundle_sha256: self.sha256_hex.clone(),
                    data: data.clone(),
                    is_last: idx + 1 == self.chunks.len(),
                }
            })
            .collect()
    }
}

/// Worker-side reassembler for `<= 1 MB` [`pb::FeederBundleChunk`] gRPC streams.
#[derive(Debug, Default)]
pub struct FeederBundleAssembler {
    expected_chunk_index: u64,
    expected_total_bytes: Option<u64>,
    expected_sha256: Option<String>,
    buffer: Vec<u8>,
}

impl FeederBundleAssembler {
    /// Create a new empty assembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Push a received [`pb::FeederBundleChunk`].
    ///
    /// Returns `Ok(Some(bytes))` once the final chunk arrives and SHA-256 + length verify,
    /// or `Ok(None)` if more chunks are expected.
    pub fn push_chunk(
        &mut self,
        chunk: pb::FeederBundleChunk,
    ) -> Result<Option<Vec<u8>>, DataSyncError> {
        if chunk.data.len() > MAX_FEEDER_CHUNK_BYTES {
            return Err(DataSyncError::ChunkTooLarge {
                chunk_index: chunk.chunk_index,
                size_bytes: chunk.data.len(),
                max_bytes: MAX_FEEDER_CHUNK_BYTES,
            });
        }
        if chunk.chunk_index != self.expected_chunk_index {
            return Err(DataSyncError::UnexpectedChunkIndex {
                expected: self.expected_chunk_index,
                actual: chunk.chunk_index,
            });
        }
        if self.expected_total_bytes.is_none() {
            self.expected_total_bytes = Some(chunk.total_bytes);
            self.expected_sha256 = Some(chunk.bundle_sha256.clone());
            if let Ok(cap) = usize::try_from(chunk.total_bytes) {
                self.buffer.reserve(cap);
            }
        }

        self.buffer.extend_from_slice(&chunk.data);
        self.expected_chunk_index = self.expected_chunk_index.saturating_add(1);

        if chunk.is_last {
            let received = u64::try_from(self.buffer.len()).unwrap_or(u64::MAX);
            let expected = self.expected_total_bytes.unwrap_or(0);
            if received != expected {
                return Err(DataSyncError::IncompleteBundle { received, expected });
            }
            let actual_sha = sha256_hex(&self.buffer);
            if let Some(expected_sha) = &self.expected_sha256
                && !expected_sha.is_empty()
                && actual_sha != *expected_sha
            {
                return Err(DataSyncError::BundleChecksumMismatch {
                    expected: expected_sha.clone(),
                    actual: actual_sha,
                });
            }
            return Ok(Some(std::mem::take(&mut self.buffer)));
        }

        Ok(None)
    }
}

/// Pre-compiled gRPC `FileDescriptorSet` bundle, inlineable `<= 1 MiB` or chunked `> 1 MiB`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoBundleData {
    pub bundle_id: String,
    pub total_bytes: u64,
    pub sha256_hex: String,
    pub chunks: Vec<Vec<u8>>,
}

impl ProtoBundleData {
    /// Package compiled `FileDescriptorSet` bytes, enforcing `max_bundle_bytes`.
    pub fn from_bytes(
        bundle_id: impl Into<String>,
        data: &[u8],
        max_bundle_bytes: u64,
    ) -> Result<Self, DataSyncError> {
        let bundle_id = bundle_id.into();
        let total_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if total_bytes > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("proto-bundle:{bundle_id}"),
                size_bytes: total_bytes,
                max_bytes: max_bundle_bytes,
            });
        }

        let sha256_hex = sha256_hex(data);
        let chunks = if data.is_empty() {
            vec![Vec::new()]
        } else {
            data.chunks(MAX_FEEDER_CHUNK_BYTES)
                .map(|c| c.to_vec())
                .collect()
        };

        Ok(Self {
            bundle_id,
            total_bytes,
            sha256_hex,
            chunks,
        })
    }

    /// Build a [`pb::ProtoBundle`] descriptor: inline if `<= 1 MiB`, otherwise `streamed = true`.
    #[must_use]
    pub fn to_proto_bundle(&self) -> pb::ProtoBundle {
        if self.total_bytes <= MAX_PROTO_INLINE_BYTES as u64 && self.chunks.len() == 1 {
            pb::ProtoBundle {
                bundle_id: self.bundle_id.clone(),
                total_bytes: self.total_bytes,
                bundle_sha256: self.sha256_hex.clone(),
                descriptor_set_bytes: self.chunks[0].clone(),
                streamed: false,
            }
        } else {
            pb::ProtoBundle {
                bundle_id: self.bundle_id.clone(),
                total_bytes: self.total_bytes,
                bundle_sha256: self.sha256_hex.clone(),
                descriptor_set_bytes: Vec::new(),
                streamed: true,
            }
        }
    }

    /// Convert this bundle into `<= 1 MiB` [`pb::ProtoBundleChunk`] messages for `StreamProtoBundle`.
    #[must_use]
    pub fn to_proto_chunks(&self, run_id: &str) -> Vec<pb::ProtoBundleChunk> {
        let total_chunks = u64::try_from(self.chunks.len()).unwrap_or(u64::MAX);
        self.chunks
            .iter()
            .enumerate()
            .map(|(idx, data)| {
                let chunk_index = u64::try_from(idx).unwrap_or(u64::MAX);
                pb::ProtoBundleChunk {
                    run_id: run_id.to_string(),
                    bundle_id: self.bundle_id.clone(),
                    chunk_index,
                    total_chunks,
                    total_bytes: self.total_bytes,
                    bundle_sha256: self.sha256_hex.clone(),
                    data: data.clone(),
                    is_last: idx + 1 == self.chunks.len(),
                }
            })
            .collect()
    }
}

/// Verify an inline [`pb::ProtoBundle`] length, bounds, and non-empty SHA-256 checksum and return its bytes.
pub fn verify_inline_proto_bundle(bundle: &pb::ProtoBundle) -> Result<Vec<u8>, DataSyncError> {
    if bundle.streamed {
        return Err(DataSyncError::InvalidConfig(
            "inline ProtoBundle cannot have streamed=true".to_string(),
        ));
    }
    if bundle.bundle_sha256.trim().is_empty() {
        return Err(DataSyncError::InvalidConfig(
            "ProtoBundle must include a non-empty bundle_sha256".to_string(),
        ));
    }
    if bundle.total_bytes > DEFAULT_MAX_BUNDLE_BYTES {
        return Err(DataSyncError::BundleTooLarge {
            path: format!("proto-bundle:{}", bundle.bundle_id),
            size_bytes: bundle.total_bytes,
            max_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        });
    }
    let received = u64::try_from(bundle.descriptor_set_bytes.len()).unwrap_or(u64::MAX);
    if received > DEFAULT_MAX_BUNDLE_BYTES {
        return Err(DataSyncError::BundleTooLarge {
            path: format!("proto-bundle:{}", bundle.bundle_id),
            size_bytes: received,
            max_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        });
    }
    if received != bundle.total_bytes {
        return Err(DataSyncError::IncompleteBundle {
            received,
            expected: bundle.total_bytes,
        });
    }
    let actual_sha = sha256_hex(&bundle.descriptor_set_bytes);
    if actual_sha != bundle.bundle_sha256 {
        return Err(DataSyncError::BundleChecksumMismatch {
            expected: bundle.bundle_sha256.clone(),
            actual: actual_sha,
        });
    }
    Ok(bundle.descriptor_set_bytes.clone())
}

/// Worker-side reassembler for `<= 1 MiB` [`pb::ProtoBundleChunk`] gRPC streams.
#[derive(Debug)]
pub struct ProtoBundleAssembler {
    max_bundle_bytes: u64,
    expected_chunk_index: u64,
    expected_total_bytes: Option<u64>,
    expected_sha256: Option<String>,
    buffer: Vec<u8>,
}

impl Default for ProtoBundleAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtoBundleAssembler {
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_bundle_bytes(DEFAULT_MAX_BUNDLE_BYTES)
    }

    #[must_use]
    pub fn with_max_bundle_bytes(max_bundle_bytes: u64) -> Self {
        Self {
            max_bundle_bytes,
            expected_chunk_index: 0,
            expected_total_bytes: None,
            expected_sha256: None,
            buffer: Vec::new(),
        }
    }

    pub fn with_expected(
        max_bundle_bytes: u64,
        total_bytes: u64,
        sha256_hex: impl Into<String>,
    ) -> Result<Self, DataSyncError> {
        let sha256 = sha256_hex.into();
        if sha256.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "ProtoBundle must include a non-empty bundle_sha256".to_string(),
            ));
        }
        if total_bytes > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: "proto-bundle".to_string(),
                size_bytes: total_bytes,
                max_bytes: max_bundle_bytes,
            });
        }
        Ok(Self {
            max_bundle_bytes,
            expected_chunk_index: 0,
            expected_total_bytes: Some(total_bytes),
            expected_sha256: Some(sha256),
            buffer: Vec::new(),
        })
    }

    #[must_use]
    pub fn received_bytes(&self) -> u64 {
        u64::try_from(self.buffer.len()).unwrap_or(u64::MAX)
    }

    /// Push a received [`pb::ProtoBundleChunk`].
    ///
    /// Returns `Ok(Some(bytes))` once the final chunk arrives and SHA-256 + length verify.
    pub fn push_chunk(
        &mut self,
        chunk: pb::ProtoBundleChunk,
    ) -> Result<Option<Vec<u8>>, DataSyncError> {
        if chunk.data.len() > MAX_FEEDER_CHUNK_BYTES {
            return Err(DataSyncError::ChunkTooLarge {
                chunk_index: chunk.chunk_index,
                size_bytes: chunk.data.len(),
                max_bytes: MAX_FEEDER_CHUNK_BYTES,
            });
        }
        if chunk.chunk_index != self.expected_chunk_index {
            return Err(DataSyncError::UnexpectedChunkIndex {
                expected: self.expected_chunk_index,
                actual: chunk.chunk_index,
            });
        }
        if chunk.bundle_sha256.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "ProtoBundleChunk must include a non-empty bundle_sha256".to_string(),
            ));
        }
        if chunk.total_bytes > self.max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("proto-bundle:{}", chunk.bundle_id),
                size_bytes: chunk.total_bytes,
                max_bytes: self.max_bundle_bytes,
            });
        }

        if let Some(expected_total) = self.expected_total_bytes {
            if chunk.total_bytes != expected_total {
                return Err(DataSyncError::InvalidConfig(format!(
                    "ProtoBundleChunk total_bytes {} does not match expected {}",
                    chunk.total_bytes, expected_total
                )));
            }
        } else {
            self.expected_total_bytes = Some(chunk.total_bytes);
        }

        if let Some(expected_sha) = &self.expected_sha256 {
            if chunk.bundle_sha256 != *expected_sha {
                return Err(DataSyncError::BundleChecksumMismatch {
                    expected: expected_sha.clone(),
                    actual: chunk.bundle_sha256,
                });
            }
        } else {
            self.expected_sha256 = Some(chunk.bundle_sha256);
        }

        if chunk.chunk_index == 0
            && let Ok(cap) = usize::try_from(chunk.total_bytes.min(self.max_bundle_bytes))
            && cap > self.buffer.capacity()
        {
            self.buffer.reserve(cap - self.buffer.len());
        }

        let expected_total = self.expected_total_bytes.unwrap_or(0);
        let chunk_len = u64::try_from(chunk.data.len()).unwrap_or(u64::MAX);
        let next_len = self.received_bytes().saturating_add(chunk_len);
        if next_len > self.max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("proto-bundle:{}", chunk.bundle_id),
                size_bytes: next_len,
                max_bytes: self.max_bundle_bytes,
            });
        }
        if next_len > expected_total {
            return Err(DataSyncError::IncompleteBundle {
                received: next_len,
                expected: expected_total,
            });
        }

        self.buffer.extend_from_slice(&chunk.data);
        self.expected_chunk_index = self.expected_chunk_index.saturating_add(1);

        if chunk.is_last {
            let received = self.received_bytes();
            if received != expected_total {
                return Err(DataSyncError::IncompleteBundle {
                    received,
                    expected: expected_total,
                });
            }
            if chunk.total_chunks > 0 && self.expected_chunk_index != chunk.total_chunks {
                return Err(DataSyncError::IncompleteBundle {
                    received,
                    expected: expected_total,
                });
            }
            let expected_sha = self.expected_sha256.as_deref().ok_or_else(|| {
                DataSyncError::InvalidConfig(
                    "ProtoBundleChunk missing expected bundle_sha256".to_string(),
                )
            })?;
            let actual_sha = sha256_hex(&self.buffer);
            if actual_sha != expected_sha {
                return Err(DataSyncError::BundleChecksumMismatch {
                    expected: expected_sha.to_string(),
                    actual: actual_sha,
                });
            }
            return Ok(Some(std::mem::take(&mut self.buffer)));
        }

        Ok(None)
    }
}

fn inline_rhai_source(src: &mut RhaiScriptSource) -> Result<(), DataSyncError> {
    if let Some(path) = src.path.take() {
        if path.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "rhai hook script path must not be empty".to_string(),
            ));
        }
        let meta = std::fs::metadata(&path)?;
        if meta.len() > MAX_YAML_BYTES as u64 {
            return Err(DataSyncError::InvalidConfig(format!(
                "rhai hook script '{path}' exceeds maximum size ({MAX_YAML_BYTES} bytes)"
            )));
        }
        let content = std::fs::read_to_string(&path)?;
        if content.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(format!(
                "rhai hook script '{path}' must not be empty"
            )));
        }
        src.script = Some(content);
    }
    Ok(())
}

fn inline_hooks_config(hooks: &mut HooksConfig) -> Result<(), DataSyncError> {
    if let Some(before) = &mut hooks.before_request {
        inline_rhai_source(before)?;
    }
    if let Some(after) = &mut hooks.after_response {
        inline_rhai_source(after)?;
    }
    Ok(())
}

/// Sanitize and prepare a validated [`Spec`] for distribution to cluster workers:
/// - Strips coordinator-only `setup`, `teardown`, `telemetry`, and the coordinator-only `auth`
///   token strategies (`step`, `oauth2_client_credentials`, `jwt_assertion`) so collector and IdP
///   credentials are never transmitted and workers never bind `/metrics` or push directly.
///   Worker-side `auth.aws_sigv4` (per-request signing) and `auth.mtls_client_rotation` survive
///   (M9 / ADR-0015); see [`AuthConfig::worker_side`].
/// - Inlines any `hooks.*.path` Rhai script files into `RhaiScriptSource { script: Some(..), path: None }`
///   so remote workers do not require shared filesystem access to `.rhai` files.
pub fn prepare_worker_spec(spec: &Spec) -> Result<Spec, DataSyncError> {
    let mut worker_spec = spec.clone();
    worker_spec.setup.clear();
    worker_spec.teardown.clear();
    worker_spec.auth = spec.auth.as_ref().and_then(AuthConfig::worker_side);
    worker_spec.telemetry = None;

    if let Some(hooks) = &mut worker_spec.hooks {
        inline_hooks_config(hooks)?;
    }
    for scenario in &mut worker_spec.scenarios {
        for step in &mut scenario.steps {
            if let Some(hooks) = &mut step.hooks {
                inline_hooks_config(hooks)?;
            }
        }
    }

    Ok(worker_spec)
}

/// Compute `per_vu` `global_vu_offset` for each worker from its sharded [`WorkerSlice`].
///
/// Workers are ordered deterministically by `worker_id`, so worker `i` receives
/// `sum_{j < i} slices[j].vus`, ensuring disjoint global VU indices across the cluster.
#[must_use]
pub fn assign_global_vu_offsets(slices: &[WorkerSlice]) -> HashMap<String, u64> {
    let mut ordered = slices.to_vec();
    ordered.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));

    let mut offsets = HashMap::with_capacity(ordered.len());
    let mut running = 0u64;
    for slice in ordered {
        offsets.insert(slice.worker_id, running);
        running = running.saturating_add(slice.vus);
    }
    offsets
}

/// Deterministic per-worker LLM cost-cap shard (M6 #181): `floor(cap / W)` nano-USD.
///
/// Flooring guarantees `W * shard <= cap`, so the sum of every worker's local cost ledger can
/// never exceed the operator's global `max_estimated_cost_usd` budget. Returns `None` when no
/// cap is active or there are no workers to shard across. A cap smaller than `W` nano-USD yields
/// `Some(0)`: every priced LLM reservation is refused (loopback/$0 calls still run).
#[must_use]
pub fn shard_cost_cap_nano(cap_nano_usd: Option<u64>, workers: usize) -> Option<u64> {
    let cap = cap_nano_usd?;
    let w = u64::try_from(workers).ok().filter(|w| *w > 0)?;
    Some(cap / w)
}

/// Coordinator-side LLM cost pre-flight (review round 1, #120 AC3 / #181).
///
/// Runs [`loadbench_core::safety::plan_llm_costs`] against the coordinator's effective policy
/// before anything is dispatched, so an unpriced non-loopback model, a missing `max_tokens` under
/// an operator-policy cap, or a model without an operator price under an operator cap fails the
/// whole run with exit `3` instead of each worker silently using its own (weaker) local policy.
/// Returns the operator-managed flag and operator pricing table to forward to workers in
/// `StartRunCommand.llm_operator_managed` / `llm_operator_pricing`.
pub fn coordinator_llm_preflight(
    spec: &loadbench_core::config::Spec,
    effective: &loadbench_core::safety::EffectivePolicy,
) -> Result<(bool, Vec<pb::LlmModelPricing>), loadbench_core::config::ConfigError> {
    let plan = loadbench_core::safety::plan_llm_costs(spec, effective)?;
    let llm_relevant = !plan.is_empty()
        || effective.max_estimated_cost_usd.is_some()
        || !effective.pricing.is_empty();
    Ok((
        effective.operator_managed && llm_relevant,
        llm_pricing_to_proto(&effective.pricing),
    ))
}

/// Operator pricing table as exact nano-USD protobuf entries (sorted by model).
#[must_use]
pub fn llm_pricing_to_proto(
    table: &loadbench_core::safety::PricingTable,
) -> Vec<pb::LlmModelPricing> {
    table
        .iter()
        .map(|(model, p)| pb::LlmModelPricing {
            model: model.clone(),
            input_per_1m: p.input_per_1m,
            output_per_1m: p.output_per_1m,
            cached_per_1m: p.cached_per_1m,
            reasoning_per_1m: p.reasoning_per_1m,
        })
        .collect()
}

/// Worker side of [`coordinator_llm_preflight`]: mark the worker's effective policy
/// operator-managed when the coordinator's is, and merge the coordinator's operator pricing into
/// the worker's local price floors (field-wise max per model lookup).
pub fn apply_coordinator_llm_policy(
    effective: &mut loadbench_core::safety::EffectivePolicy,
    start: &pb::StartRunCommand,
) {
    effective.operator_managed |= start.llm_operator_managed;
    if start.llm_operator_pricing.is_empty() {
        return;
    }
    let coordinator: loadbench_core::safety::PricingTable = start
        .llm_operator_pricing
        .iter()
        .map(|p| {
            (
                p.model.clone(),
                loadbench_core::safety::ModelPricing {
                    input_per_1m: p.input_per_1m,
                    output_per_1m: p.output_per_1m,
                    cached_per_1m: p.cached_per_1m,
                    reasoning_per_1m: p.reasoning_per_1m,
                },
            )
        })
        .collect();
    effective.pricing =
        loadbench_core::safety::merge_pricing_floors(&effective.pricing, &coordinator);
}

/// Worker-side LLM policy for one received `StartRunCommand` shard: the coordinator `--policy`
/// rules ([`apply_coordinator_llm_policy`]) plus this worker's `floor(cap / W)` nano-USD shard of
/// the global LLM budget (`min` keeps any tighter local worker `--policy` cap). Called by the
/// worker before building its runner (review round 2: extracted so the wire path is testable).
pub fn apply_worker_llm_policy(
    effective: &mut loadbench_core::safety::EffectivePolicy,
    start: &pb::StartRunCommand,
) {
    apply_coordinator_llm_policy(effective, start);
    if let Some(shard) = start.max_estimated_cost_nano_usd {
        effective.max_estimated_cost_usd = Some(
            effective
                .max_estimated_cost_usd
                .map_or(shard, |local| local.min(shard)),
        );
    }
}

/// Half-open row index range `[start_row, end_row)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowRange {
    pub start_row: u64,
    pub end_row: u64,
}

impl RowRange {
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.end_row.saturating_sub(self.start_row)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.end_row <= self.start_row
    }
}

/// Active batch lease held by a worker for a `unique` feeder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLease {
    pub lease_id: u64,
    pub worker_id: String,
    pub feeder_name: String,
    pub start_row: u64,
    pub end_row: u64,
    pub consumed_up_to: u64,
    pub started: bool,
    pub leased_at: Instant,
    pub expires_at: Instant,
}

/// Quarantined row range from a crashed/expired in-flight batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedBatch {
    pub lease_id: u64,
    pub worker_id: String,
    pub start_row: u64,
    pub end_row: u64,
    pub reason: String,
}

/// Summary of expired/crashed leases processed by [`UniqueBatchLeaser`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaseExpiryReport {
    pub expired_lease_ids: Vec<u64>,
    pub re_leased_ranges: Vec<RowRange>,
    pub quarantined_ranges: Vec<QuarantinedBatch>,
}

/// Coordinator-side dynamic batch leaser for `unique` feeders with crashed-lease quarantine.
///
/// - Never duplicates already-leased/consumed rows (`[start_row, consumed_up_to)`).
/// - Unstarted/unconsumed batches from crashed workers are placed back in the re-leasable queue.
/// - Mid-batch in-flight remainders (`started && consumed_up_to < end_row`) are quarantined
///   by default (or re-leased if `quarantine_in_flight` is `false`).
#[derive(Debug)]
pub struct UniqueBatchLeaser {
    feeder_name: String,
    total_rows: u64,
    default_batch_size: u64,
    lease_ttl: Duration,
    quarantine_in_flight: bool,
    next_row: u64,
    next_lease_id: u64,
    active_leases: HashMap<u64, BatchLease>,
    re_leasable: VecDeque<RowRange>,
    quarantined: Vec<QuarantinedBatch>,
}

impl UniqueBatchLeaser {
    /// Create a new [`UniqueBatchLeaser`] for `feeder_name` covering `0..total_rows`.
    #[must_use]
    pub fn new(
        feeder_name: impl Into<String>,
        total_rows: u64,
        default_batch_size: u64,
        lease_ttl: Duration,
    ) -> Self {
        Self {
            feeder_name: feeder_name.into(),
            total_rows,
            default_batch_size: default_batch_size.max(1),
            lease_ttl: if lease_ttl.is_zero() {
                Duration::from_secs(15)
            } else {
                lease_ttl
            },
            quarantine_in_flight: true,
            next_row: 0,
            next_lease_id: 1,
            active_leases: HashMap::new(),
            re_leasable: VecDeque::new(),
            quarantined: Vec::new(),
        }
    }

    /// Configure whether mid-batch in-flight remainders are quarantined (`true`, default)
    /// or re-leased (`false`).
    pub fn set_quarantine_in_flight(&mut self, quarantine: bool) {
        self.quarantine_in_flight = quarantine;
    }

    /// Lease the next batch of up to `requested_rows` (or `default_batch_size`) for `worker_id`.
    ///
    /// Returns `None` when all rows have been leased or quarantined.
    pub fn lease_batch(
        &mut self,
        worker_id: &str,
        requested_rows: Option<u64>,
        now: Instant,
    ) -> Option<BatchLease> {
        let count = requested_rows
            .filter(|&r| r > 0)
            .unwrap_or(self.default_batch_size);

        let range = if let Some(mut front) = self.re_leasable.pop_front() {
            if front.len() > count {
                let split = front.start_row.saturating_add(count);
                let remainder = RowRange {
                    start_row: split,
                    end_row: front.end_row,
                };
                front.end_row = split;
                self.re_leasable.push_front(remainder);
            }
            front
        } else if self.next_row < self.total_rows {
            let start_row = self.next_row;
            let end_row = start_row.saturating_add(count).min(self.total_rows);
            self.next_row = end_row;
            RowRange { start_row, end_row }
        } else {
            return None;
        };

        let lease_id = self.next_lease_id;
        self.next_lease_id = self.next_lease_id.saturating_add(1);
        let lease = BatchLease {
            lease_id,
            worker_id: worker_id.to_string(),
            feeder_name: self.feeder_name.clone(),
            start_row: range.start_row,
            end_row: range.end_row,
            consumed_up_to: range.start_row,
            started: false,
            leased_at: now,
            expires_at: now + self.lease_ttl,
        };
        self.active_leases.insert(lease_id, lease.clone());
        Some(lease)
    }

    /// Worker holding active lease `lease_id`, if any.
    #[must_use]
    pub fn lease_owner(&self, lease_id: u64) -> Option<&str> {
        self.active_leases
            .get(&lease_id)
            .map(|l| l.worker_id.as_str())
    }

    /// Acknowledge progress or completion for `lease_id` held by `worker_id` and renew its
    /// lease TTL. Returns `false` (and changes nothing) for an unknown lease or one leased to a
    /// different worker, so one worker can never complete or extend another worker's batch.
    pub fn ack_progress(
        &mut self,
        worker_id: &str,
        lease_id: u64,
        consumed_rows: u64,
        completed: bool,
        now: Instant,
    ) -> bool {
        let Some(lease) = self.active_leases.get_mut(&lease_id) else {
            return false;
        };
        if lease.worker_id != worker_id {
            return false;
        }
        lease.started = true;
        let new_pos = lease
            .start_row
            .saturating_add(consumed_rows)
            .min(lease.end_row);
        if new_pos > lease.consumed_up_to {
            lease.consumed_up_to = new_pos;
        }
        lease.expires_at = now + self.lease_ttl;

        if completed || lease.consumed_up_to >= lease.end_row {
            self.active_leases.remove(&lease_id);
        }
        true
    }

    /// Expire all leases with `expires_at <= now`, quarantining mid-batch remainders
    /// and re-queuing unstarted batches without duplicating already-leased rows.
    pub fn expire_stale_leases(&mut self, now: Instant) -> LeaseExpiryReport {
        let expired_ids: Vec<u64> = self
            .active_leases
            .iter()
            .filter_map(|(&id, lease)| (now >= lease.expires_at).then_some(id))
            .collect();
        self.expire_lease_ids(&expired_ids, "lease expired")
    }

    /// Immediately expire all active leases held by `worker_id` (e.g. on worker drop).
    pub fn expire_worker_leases(&mut self, worker_id: &str, reason: &str) -> LeaseExpiryReport {
        let expired_ids: Vec<u64> = self
            .active_leases
            .iter()
            .filter_map(|(&id, lease)| (lease.worker_id == worker_id).then_some(id))
            .collect();
        self.expire_lease_ids(&expired_ids, reason)
    }

    fn expire_lease_ids(&mut self, lease_ids: &[u64], reason: &str) -> LeaseExpiryReport {
        let mut report = LeaseExpiryReport::default();
        let mut sorted_ids = lease_ids.to_vec();
        sorted_ids.sort_unstable();

        for id in sorted_ids {
            let Some(lease) = self.active_leases.remove(&id) else {
                continue;
            };
            report.expired_lease_ids.push(id);
            if lease.consumed_up_to >= lease.end_row {
                continue;
            }
            let unconsumed = RowRange {
                start_row: lease.consumed_up_to,
                end_row: lease.end_row,
            };
            if lease.started && self.quarantine_in_flight {
                let q = QuarantinedBatch {
                    lease_id: id,
                    worker_id: lease.worker_id,
                    start_row: unconsumed.start_row,
                    end_row: unconsumed.end_row,
                    reason: reason.to_string(),
                };
                self.quarantined.push(q.clone());
                report.quarantined_ranges.push(q);
            } else {
                self.re_leasable.push_back(unconsumed);
                report.re_leased_ranges.push(unconsumed);
            }
        }
        report
    }

    /// Number of currently active leases.
    #[must_use]
    pub fn active_lease_count(&self) -> usize {
        self.active_leases.len()
    }

    /// Number of queued unconsumed ranges waiting for re-lease.
    #[must_use]
    pub fn re_leasable_count(&self) -> usize {
        self.re_leasable.len()
    }

    /// Quarantined ranges recorded from crashed in-flight leases.
    #[must_use]
    pub fn quarantined_batches(&self) -> &[QuarantinedBatch] {
        &self.quarantined
    }

    /// Configured lease TTL.
    #[must_use]
    pub const fn lease_ttl(&self) -> Duration {
        self.lease_ttl
    }

    /// Whether all rows have been leased and no active or re-leasable batches remain.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.next_row >= self.total_rows
            && self.re_leasable.is_empty()
            && self.active_leases.is_empty()
    }
}

/// Maximum size of one WASM hook module distributed through `StreamWasmBundle` (4 MiB).
pub const MAX_WASM_BUNDLE_MODULE_BYTES: usize = 4 * 1024 * 1024;
/// Chunk size used when streaming WASM modules to workers.
pub const WASM_BUNDLE_CHUNK_BYTES: usize = 256 * 1024;
/// Prefix of a content-addressed worker-spec `wasm_path` (`sha256:<64 lowercase hex>`).
pub const WASM_CONTENT_REF_PREFIX: &str = "sha256:";

/// Content-addressed WASM hook modules for a run (`sha256 hex -> bytes`).
///
/// Built on the coordinator by [`prepare_worker_spec_with_wasm`], served to workers by
/// `StreamWasmBundle`, and held per run on workers (cleared by `WorkerRuntimeState::reset`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WasmBundle {
    modules: std::collections::BTreeMap<String, Arc<[u8]>>,
}

impl fmt::Debug for WasmBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print module bytes.
        f.debug_struct("WasmBundle")
            .field("modules", &self.modules.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl WasmBundle {
    /// Insert `bytes` after enforcing [`MAX_WASM_BUNDLE_MODULE_BYTES`]; returns the sha256 hex.
    ///
    /// # Errors
    /// [`DataSyncError::InvalidConfig`] when the module exceeds the cap.
    pub fn insert(&mut self, bytes: &[u8]) -> Result<String, DataSyncError> {
        if bytes.len() > MAX_WASM_BUNDLE_MODULE_BYTES {
            return Err(DataSyncError::InvalidConfig(format!(
                "wasm hook module is {} bytes, exceeding the {MAX_WASM_BUNDLE_MODULE_BYTES} byte cluster bundle limit",
                bytes.len()
            )));
        }
        let hash = wasm_sha256_hex(bytes);
        self.modules
            .entry(hash.clone())
            .or_insert_with(|| Arc::from(bytes));
        Ok(hash)
    }

    /// Insert bytes that must hash to `expected` (worker side).
    ///
    /// # Errors
    /// [`DataSyncError::InvalidConfig`] on size-cap violation or hash mismatch.
    pub fn insert_verified(&mut self, expected: &str, bytes: &[u8]) -> Result<(), DataSyncError> {
        if bytes.len() > MAX_WASM_BUNDLE_MODULE_BYTES {
            return Err(DataSyncError::InvalidConfig(format!(
                "wasm bundle module is {} bytes, exceeding the {MAX_WASM_BUNDLE_MODULE_BYTES} byte limit",
                bytes.len()
            )));
        }
        let actual = wasm_sha256_hex(bytes);
        if !crate::constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
            return Err(DataSyncError::InvalidConfig(format!(
                "wasm bundle module hash mismatch (expected sha256 {expected})"
            )));
        }
        self.modules.insert(actual, Arc::from(bytes));
        Ok(())
    }

    /// Module bytes by sha256 hex.
    #[must_use]
    pub fn get(&self, sha256: &str) -> Option<Arc<[u8]>> {
        self.modules.get(sha256).cloned()
    }

    /// Number of modules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.modules.len()
    }

    /// `true` when no modules are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }

    /// Remove every module, returning how many were held.
    pub fn clear(&mut self) -> usize {
        let n = self.modules.len();
        self.modules.clear();
        n
    }

    /// Runner pre-load map keyed by the worker-spec `wasm_path` (`sha256:<hex>`).
    #[must_use]
    pub fn to_preloaded_modules(&self) -> std::collections::BTreeMap<String, Arc<[u8]>> {
        self.modules
            .iter()
            .map(|(h, b)| (format!("{WASM_CONTENT_REF_PREFIX}{h}"), Arc::clone(b)))
            .collect()
    }

    /// Split one module into `StreamWasmBundle` chunks.
    #[must_use]
    pub fn to_chunks(&self, run_id: &str, sha256: &str) -> Option<Vec<pb::WasmBundleChunk>> {
        let bytes = self.modules.get(sha256)?;
        let total_bytes = bytes.len() as u64;
        let parts: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[][..]]
        } else {
            bytes.chunks(WASM_BUNDLE_CHUNK_BYTES).collect()
        };
        let total_chunks = parts.len() as u64;
        Some(
            parts
                .into_iter()
                .enumerate()
                .map(|(i, data)| pb::WasmBundleChunk {
                    run_id: run_id.to_string(),
                    sha256: sha256.to_string(),
                    chunk_index: i as u64,
                    total_chunks,
                    total_bytes,
                    data: data.to_vec(),
                    is_last: i as u64 + 1 == total_chunks,
                })
                .collect(),
        )
    }
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn wasm_sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a worker-spec `wasm_path` of the form `sha256:<64 lowercase hex>`.
#[must_use]
pub fn parse_wasm_content_ref(path: &str) -> Option<&str> {
    let hex = path.strip_prefix(WASM_CONTENT_REF_PREFIX)?;
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(hex)
}

fn content_address_wasm_source(
    src: &mut RhaiScriptSource,
    bundle: &mut WasmBundle,
) -> Result<(), DataSyncError> {
    let Some(path) = src.wasm_path.clone() else {
        return Ok(());
    };
    if path.trim().is_empty() {
        return Err(DataSyncError::InvalidConfig(
            "wasm hook path must not be empty".to_string(),
        ));
    }
    let meta = std::fs::metadata(&path)?;
    if meta.len() > MAX_WASM_BUNDLE_MODULE_BYTES as u64 {
        return Err(DataSyncError::InvalidConfig(format!(
            "wasm hook module '{path}' exceeds the {MAX_WASM_BUNDLE_MODULE_BYTES} byte cluster bundle limit"
        )));
    }
    let bytes = std::fs::read(&path)?;
    let hash = bundle.insert(&bytes)?;
    src.wasm_path = Some(format!("{WASM_CONTENT_REF_PREFIX}{hash}"));
    Ok(())
}

fn content_address_hooks(
    hooks: &mut HooksConfig,
    bundle: &mut WasmBundle,
) -> Result<(), DataSyncError> {
    for src in [&mut hooks.before_request, &mut hooks.after_response]
        .into_iter()
        .flatten()
    {
        content_address_wasm_source(src, bundle)?;
    }
    Ok(())
}

/// [`prepare_worker_spec`] plus WASM distribution (M9 #155): every `hooks.*.wasm_path` is read
/// on the coordinator (<= [`MAX_WASM_BUNDLE_MODULE_BYTES`]), stored in the returned
/// [`WasmBundle`], and rewritten to `sha256:<hex>` so workers fetch module bytes by content
/// hash through `StreamWasmBundle` instead of opening paths. Register the bundle with
/// `CoordinatorState::register_wasm_bundle` before broadcasting the run.
///
/// # Errors
/// [`DataSyncError`] for unreadable / oversized modules or Rhai inlining failures.
pub fn prepare_worker_spec_with_wasm(spec: &Spec) -> Result<(Spec, WasmBundle), DataSyncError> {
    let mut worker_spec = prepare_worker_spec(spec)?;
    let mut bundle = WasmBundle::default();
    if let Some(hooks) = &mut worker_spec.hooks {
        content_address_hooks(hooks, &mut bundle)?;
    }
    for scenario in &mut worker_spec.scenarios {
        for step in &mut scenario.steps {
            if let Some(hooks) = &mut step.hooks {
                content_address_hooks(hooks, &mut bundle)?;
            }
        }
    }
    Ok((worker_spec, bundle))
}

/// Every content-addressed (`sha256:<hex>`) WASM hook hash referenced by a worker spec.
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] when a worker spec still carries a plain `wasm_path`
/// (workers never read module paths).
pub fn worker_spec_wasm_hashes(spec: &Spec) -> Result<BTreeSet<String>, DataSyncError> {
    let mut out = BTreeSet::new();
    for (path, hooks) in loadbench_core::config::spec_hooks_blocks(spec) {
        for (field, src) in hooks.sources() {
            if let Some(wasm_path) = &src.wasm_path {
                let Some(hash) = parse_wasm_content_ref(wasm_path) else {
                    return Err(DataSyncError::InvalidConfig(format!(
                        "{path}/{field}/wasm_path must be a content-addressed 'sha256:<hex>' reference on workers"
                    )));
                };
                out.insert(hash.to_string());
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_cap_shards_floor_cap_over_workers() {
        assert_eq!(shard_cost_cap_nano(None, 4), None);
        assert_eq!(shard_cost_cap_nano(Some(1_000), 0), None);
        assert_eq!(shard_cost_cap_nano(Some(1_000), 1), Some(1_000));
        assert_eq!(shard_cost_cap_nano(Some(1_000), 3), Some(333));
        assert_eq!(shard_cost_cap_nano(Some(2), 3), Some(0));
        assert_eq!(shard_cost_cap_nano(Some(u64::MAX), 2), Some(u64::MAX / 2));
        // The sum of every shard never exceeds the global cap.
        for cap in [1u64, 7, 999, 1_000_000_007, 5_000_000_000] {
            for w in 1usize..=17 {
                let shard = shard_cost_cap_nano(Some(cap), w).unwrap();
                assert!(u128::from(shard) * w as u128 <= u128::from(cap));
                assert_eq!(shard, cap / w as u64);
            }
        }
    }

    #[test]
    fn chunking_and_reassembly_respects_1mb_limit() {
        let size = 2 * 1024 * 1024 + 345_678;
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();

        let bundle = FeederBundle::from_bytes(
            "users",
            "users.csv",
            &payload,
            DEFAULT_MAX_BUNDLE_BYTES,
            false,
        )
        .expect("bundle within 50 MB limit");

        assert_eq!(bundle.chunks.len(), 3);
        for chunk in &bundle.chunks {
            assert!(chunk.len() <= MAX_FEEDER_CHUNK_BYTES);
        }

        let proto_chunks = bundle.to_proto_chunks("run-1");
        assert_eq!(proto_chunks.len(), 3);
        assert!(!proto_chunks[0].is_last);
        assert!(!proto_chunks[1].is_last);
        assert!(proto_chunks[2].is_last);

        let mut assembler = FeederBundleAssembler::new();
        for (idx, chunk) in proto_chunks.into_iter().enumerate() {
            let res = assembler.push_chunk(chunk).expect("valid chunk");
            if idx < 2 {
                assert!(res.is_none());
            } else {
                let reassembled = res.expect("final chunk returns full payload");
                assert_eq!(reassembled, payload);
            }
        }
    }

    #[test]
    fn tampered_chunk_fails_sha256_verification() {
        let payload = vec![b'a'; 1024];
        let bundle = FeederBundle::from_bytes(
            "users",
            "users.csv",
            &payload,
            DEFAULT_MAX_BUNDLE_BYTES,
            false,
        )
        .unwrap();
        let mut proto_chunks = bundle.to_proto_chunks("run-1");
        proto_chunks[0].data[0] ^= 0xFF;

        let mut assembler = FeederBundleAssembler::new();
        let err = assembler.push_chunk(proto_chunks.remove(0)).unwrap_err();
        assert!(matches!(err, DataSyncError::BundleChecksumMismatch { .. }));
    }

    #[test]
    fn local_bundle_over_50mb_rejected_with_exit_3() {
        let over_limit = vec![0u8; (DEFAULT_MAX_BUNDLE_BYTES as usize) + 1];
        let err = FeederBundle::from_bytes(
            "huge",
            "huge.csv",
            &over_limit,
            DEFAULT_MAX_BUNDLE_BYTES,
            false,
        )
        .unwrap_err();
        assert!(matches!(err, DataSyncError::BundleTooLarge { .. }));
        assert_eq!(err.exit_code(), 3);

        // Shared/object storage bypasses local bundle size rejection.
        let allowed = FeederBundle::from_bytes(
            "huge",
            "huge.csv",
            &over_limit,
            DEFAULT_MAX_BUNDLE_BYTES,
            true,
        );
        assert!(allowed.is_ok());

        // Remote object_store URIs are not rejected by local bundle pre-flight.
        assert_eq!(
            validate_local_bundle_size(
                Path::new("s3://bucket/huge.csv"),
                DEFAULT_MAX_BUNDLE_BYTES,
                false
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn secret_set_propagates_to_worker_arc_swap_taint_set() {
        let store = WorkerSecretStore::default();
        let s1 = SecretSet::new(
            1,
            vec![
                SecretEntry {
                    name: "api_token".to_string(),
                    value: "tok_alpha_secret_123".to_string(),
                    is_secret: true,
                },
                SecretEntry {
                    name: "tenant_id".to_string(),
                    value: "tenant-42".to_string(),
                    is_secret: false,
                },
            ],
        );
        assert!(store.apply_secret_set(s1.clone()));
        assert_eq!(store.current_secret_set().version, 1);
        assert!(store.current_taints().contains("tok_alpha_secret_123"));
        assert!(!store.current_taints().contains("tenant-42"));
        assert!(store.redactor().is_globally_tainted("tok_alpha_secret_123"));
        assert_eq!(
            store.redactor().scrub_str("auth=tok_alpha_secret_123"),
            "auth=[REDACTED]"
        );
        assert_eq!(
            store.shared_vars().load().get("api_token"),
            Some("tok_alpha_secret_123")
        );

        // Debug representation must redact secret values.
        let dbg = format!("{:?}", s1.entries[0]);
        assert!(!dbg.contains("tok_alpha_secret_123"));
        assert!(dbg.contains("[REDACTED]"));

        // Stale version is ignored.
        assert!(!store.apply_secret_set(s1));

        // Newer version updates arc-swap taint set & redactor.
        let s2 = SecretSet::new(
            2,
            vec![SecretEntry {
                name: "api_token".to_string(),
                value: "tok_beta_secret_456".to_string(),
                is_secret: true,
            }],
        );
        assert!(store.apply_secret_set(s2));
        assert_eq!(store.current_secret_set().version, 2);
        assert!(store.current_taints().contains("tok_beta_secret_456"));
        assert!(store.redactor().is_globally_tainted("tok_beta_secret_456"));
    }

    #[test]
    fn per_vu_global_vu_offset_assignment_is_disjoint() {
        let slices = vec![
            WorkerSlice {
                worker_id: "worker-b".to_string(),
                rate_per_sec: 100,
                vus: 3,
                max_in_flight: Some(10),
                max_rps: Some(100),
                connections: Some(3),
            },
            WorkerSlice {
                worker_id: "worker-a".to_string(),
                rate_per_sec: 100,
                vus: 4,
                max_in_flight: Some(10),
                max_rps: Some(100),
                connections: Some(4),
            },
            WorkerSlice {
                worker_id: "worker-c".to_string(),
                rate_per_sec: 100,
                vus: 3,
                max_in_flight: Some(10),
                max_rps: Some(100),
                connections: Some(3),
            },
        ];

        let offsets = assign_global_vu_offsets(&slices);
        assert_eq!(offsets.get("worker-a"), Some(&0));
        assert_eq!(offsets.get("worker-b"), Some(&4));
        assert_eq!(offsets.get("worker-c"), Some(&7));
    }

    #[test]
    fn unique_dynamic_batch_leasing_quarantines_crashed_mid_batch_without_duplication() {
        let now = Instant::now();
        let mut leaser = UniqueBatchLeaser::new("users", 20, 5, Duration::from_secs(5));

        // Worker 1 leases two batches: [0, 5) and [5, 10).
        let b1 = leaser.lease_batch("w1", None, now).unwrap();
        let b2 = leaser.lease_batch("w1", None, now).unwrap();
        assert_eq!((b1.start_row, b1.end_row), (0, 5));
        assert_eq!((b2.start_row, b2.end_row), (5, 10));

        // Worker 1 starts batch 1 and consumes 3 rows [0, 3), then crashes before finishing.
        assert!(leaser.ack_progress("w1", b1.lease_id, 3, false, now));

        // Lease expires at now + 5s.
        let later = now + Duration::from_secs(6);
        let report = leaser.expire_stale_leases(later);

        // [0, 3) was already consumed (never duplicated); [3, 5) is quarantined; [5, 10) is re-leased.
        assert_eq!(report.quarantined_ranges.len(), 1);
        assert_eq!(report.quarantined_ranges[0].start_row, 3);
        assert_eq!(report.quarantined_ranges[0].end_row, 5);
        assert_eq!(
            report.re_leased_ranges,
            vec![RowRange {
                start_row: 5,
                end_row: 10
            }]
        );

        // Worker 2 leases all remaining available batches: [5, 10), [10, 15), [15, 20).
        let mut w2_rows = Vec::new();
        while let Some(lease) = leaser.lease_batch("w2", None, later) {
            for r in lease.start_row..lease.end_row {
                w2_rows.push(r);
            }
            assert!(leaser.ack_progress(
                "w2",
                lease.lease_id,
                lease.end_row - lease.start_row,
                true,
                later
            ));
        }
        assert_eq!(
            w2_rows,
            vec![5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]
        );
        assert!(leaser.is_exhausted());
    }

    #[test]
    fn unique_leaser_rejects_ack_from_non_owner() {
        let now = Instant::now();
        let mut leaser = UniqueBatchLeaser::new("users", 10, 5, Duration::from_secs(5));
        let b = leaser.lease_batch("w1", None, now).unwrap();
        assert_eq!(leaser.lease_owner(b.lease_id), Some("w1"));
        // w2 can neither complete nor extend w1's batch.
        assert!(!leaser.ack_progress("w2", b.lease_id, 5, true, now));
        assert_eq!(leaser.active_lease_count(), 1);
        let report = leaser.expire_stale_leases(now + Duration::from_secs(6));
        assert_eq!(report.expired_lease_ids, vec![b.lease_id]);
        // The owner's ack works.
        let b2 = leaser.lease_batch("w1", None, now).unwrap();
        assert!(leaser.ack_progress("w1", b2.lease_id, 5, true, now));
        assert_eq!(leaser.lease_owner(b2.lease_id), None);
    }

    #[test]
    fn proto_bundle_inline_and_chunked_stream_assembly_with_sha256_verification() {
        // Inline <= 1 MiB
        let small = vec![42u8; 4_096];
        let inline_bundle =
            ProtoBundleData::from_bytes("echo", &small, DEFAULT_MAX_BUNDLE_BYTES).unwrap();
        let pb_inline = inline_bundle.to_proto_bundle();
        assert!(!pb_inline.streamed);
        assert_eq!(pb_inline.descriptor_set_bytes, small);
        assert_eq!(verify_inline_proto_bundle(&pb_inline).unwrap(), small);

        // Tampered inline SHA-256 fails verification
        let mut tampered_inline = pb_inline.clone();
        tampered_inline.descriptor_set_bytes[0] ^= 0xFF;
        assert!(matches!(
            verify_inline_proto_bundle(&tampered_inline).unwrap_err(),
            DataSyncError::BundleChecksumMismatch { .. }
        ));

        // Streamed > 1 MiB
        let large_len = 2 * MAX_FEEDER_CHUNK_BYTES + 17_000;
        let large: Vec<u8> = (0..large_len).map(|i| (i % 251) as u8).collect();
        let streamed_bundle =
            ProtoBundleData::from_bytes("large", &large, DEFAULT_MAX_BUNDLE_BYTES).unwrap();
        let pb_streamed = streamed_bundle.to_proto_bundle();
        assert!(pb_streamed.streamed);
        assert!(pb_streamed.descriptor_set_bytes.is_empty());

        let chunks = streamed_bundle.to_proto_chunks("run-proto");
        assert_eq!(chunks.len(), 3);
        let mut assembler = ProtoBundleAssembler::new();
        for (idx, ch) in chunks.into_iter().enumerate() {
            let res = assembler.push_chunk(ch).unwrap();
            if idx < 2 {
                assert!(res.is_none());
            } else {
                assert_eq!(res.unwrap(), large);
            }
        }

        // Over max_bundle_bytes fails with exit code 3
        let too_big = ProtoBundleData::from_bytes("big", &large, 1024).unwrap_err();
        assert!(matches!(too_big, DataSyncError::BundleTooLarge { .. }));
        assert_eq!(too_big.exit_code(), 3);
    }

    #[test]
    fn prepare_worker_spec_strips_lifecycle_telemetry_and_inlines_hooks() {
        let dir = std::env::temp_dir().join(format!("lb_worker_spec_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let top_hook = dir.join("top_before.rhai");
        let step_hook = dir.join("step_after.rhai");
        std::fs::write(&top_hook, "fn before_request(req) { req }").unwrap();
        std::fs::write(&step_hook, "fn after_response(resp) { resp }").unwrap();

        let yaml = format!(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
setup:
  - post: "/login"
teardown:
  - post: "/logout"
auth:
  refresh_interval: "60s"
  step:
    post: "/refresh"
telemetry:
  region: "us-east-1"
  prometheus_remote_write:
    endpoint: "https://prom.example.com/write"
    headers:
      Authorization: "Bearer super-secret-prom-token"
  metrics_server:
    bind: "127.0.0.1:9090"
    auth_token: "scrape-secret"
hooks:
  before_request:
    path: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "2s"
scenarios:
  - name: "s1"
    steps:
      - get: "/items"
        hooks:
          after_response:
            path: "{}"
"#,
            top_hook.display(),
            step_hook.display()
        );
        let doc = loadbench_core::config::validate_str(&yaml).unwrap();
        let spec: Spec = serde_json::from_value(doc.value).unwrap();
        let worker_spec = prepare_worker_spec(&spec).unwrap();

        // Remove original .rhai files to prove worker_spec no longer depends on local FS.
        let _ = std::fs::remove_dir_all(&dir);

        assert!(worker_spec.setup.is_empty());
        assert!(worker_spec.teardown.is_empty());
        assert!(worker_spec.auth.is_none());
        assert!(worker_spec.telemetry.is_none());

        let top_src = worker_spec.hooks.unwrap().before_request.unwrap();
        assert_eq!(
            top_src.script.as_deref(),
            Some("fn before_request(req) { req }")
        );
        assert!(top_src.path.is_none());

        let step_src = worker_spec.scenarios[0].steps[0]
            .hooks
            .as_ref()
            .unwrap()
            .after_response
            .as_ref()
            .unwrap();
        assert_eq!(
            step_src.script.as_deref(),
            Some("fn after_response(resp) { resp }")
        );
        assert!(step_src.path.is_none());
    }

    #[test]
    fn worker_secret_store_redacts_secrets_in_debug_output() {
        let store = WorkerSecretStore::default();
        let entry_secret = format!("{}_{}", "api-tok", "synthetic-entry-secret-001");
        let taint_secret = format!("{}_{}", "taint-tok", "synthetic-taint-secret-002");
        let set = SecretSet::new(
            1,
            vec![
                SecretEntry {
                    name: "auth_token".into(),
                    value: entry_secret.clone(),
                    is_secret: true,
                },
                SecretEntry {
                    name: "public_region".into(),
                    value: "us-west-2".into(),
                    is_secret: false,
                },
            ],
        )
        .with_taint_secrets(vec![taint_secret.clone()]);
        assert!(store.apply_secret_set(set));

        let dbg = format!("{store:?}");
        assert!(!dbg.contains(&entry_secret), "{dbg}");
        assert!(!dbg.contains(&taint_secret), "{dbg}");
        assert!(dbg.contains("taint_values: \"<redacted>\""), "{dbg}");
        assert!(dbg.contains("shared_vars: \"<redacted>\""), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert!(dbg.contains("us-west-2"), "{dbg}");
    }
}
