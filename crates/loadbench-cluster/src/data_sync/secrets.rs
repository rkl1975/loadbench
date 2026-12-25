//! Versioned secret sets, AWS SigV4 / spec secret extraction, and worker-side `arc-swap` taint storage.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use loadbench_core::config::{AuthConfig, Spec};
use loadbench_core::engine::lifecycle::{SharedVars, new_shared_vars};
use loadbench_core::feeders::TemplateContext;
use loadbench_core::safety::{Redactor, is_sensitive_field_name};
use serde::{Deserialize, Serialize};

use super::DataSyncError;
use crate::pb;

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
    // allow-public-api: called by loadbench-cluster integration tests (data_sync_tests.rs, worker_reset_tests.rs)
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
    // allow-public-api: called by loadbench-cluster integration tests (data_sync_tests.rs, worker_reset_tests.rs)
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
