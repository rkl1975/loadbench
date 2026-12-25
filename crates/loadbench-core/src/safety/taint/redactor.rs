//! Global [`Redactor`] and per-iteration [`EphemeralTaintGuard`] APIs.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use http::HeaderMap;
use serde_json::Value;

use super::classify::{is_sensitive_field_name, is_sensitive_header_name};
use super::scrubbers::{
    scrub_auth_json, scrub_headers_with_variants, scrub_http_headers_with_variants,
    scrub_json_with_variants, scrub_text_with_variants, scrub_truncated_text_with_variants,
};
use super::taint_set::TaintSet;

/// Single choke-point redactor for global secret taints, sensitive headers, and query params.
///
/// Cloning [`Redactor`] shares the underlying global taint set so coordinator `setup`/`auth`
/// secret updates propagate to all sinks and workers.
#[derive(Clone)]
pub struct Redactor {
    public_env: Arc<HashSet<String>>,
    global: Arc<RwLock<TaintSet>>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tainted = self.global.read().map_or(0, |g| g.seen.len());
        f.debug_struct("Redactor")
            .field("public_env", &self.public_env)
            .field("global", &format_args!("[REDACTED; {tainted}]"))
            .finish()
    }
}

impl Drop for Redactor {
    /// The last [`Redactor`] clone wipes the shared taint set eagerly; `TaintSet`'s own `Drop`
    /// also zeroizes on release, so earlier clones never leave secrets behind.
    fn drop(&mut self) {
        if let Some(lock) = Arc::get_mut(&mut self.global)
            && let Ok(set) = lock.get_mut()
        {
            set.wipe();
        }
    }
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

impl Redactor {
    /// Create a [`Redactor`] with an empty `public_env` allowlist and empty global taint set.
    pub fn new() -> Self {
        Self {
            public_env: Arc::new(HashSet::new()),
            global: Arc::new(RwLock::new(TaintSet::default())),
        }
    }

    /// Create a [`Redactor`] with an explicit `public_env` allowlist of env var names
    /// that will never be added to the global taint set.
    #[cfg(test)]
    pub(crate) fn with_public_env<I, S>(public_env: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            public_env: Arc::new(public_env.into_iter().map(Into::into).collect()),
            global: Arc::new(RwLock::new(TaintSet::default())),
        }
    }

    /// Add a resolved `${ENV_VAR}` value to the global taint set unless `name` is in
    /// `public_env` or `value` is shorter than [`MIN_TAINT_LEN`] characters.
    #[cfg(test)]
    pub(crate) fn add_env_secret(&self, name: &str, value: &str) -> bool {
        if self.public_env.contains(name) {
            return false;
        }
        self.add_global_secret(value)
    }

    /// Add multiple `(name, value)` environment variable pairs to the global taint set.
    pub fn add_env_secrets<I, K, V>(&self, vars: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut guard = self.global.write().expect("redactor lock poisoned");
        for (name, value) in vars {
            if !self.public_env.contains(name.as_ref()) {
                guard.insert(value.as_ref());
            }
        }
    }

    /// Add a `setup` or `auth` secret (`>= 6` chars) to the global taint set.
    pub fn add_global_secret(&self, value: &str) -> bool {
        let mut guard = self.global.write().expect("redactor lock poisoned");
        guard.insert(value)
    }

    /// Add a header secret value (`>= 6` chars) to the global taint set, also registering
    /// any stripped `Bearer <token>` or `Basic <token>` suffix (`>= 6` chars).
    pub fn add_header_secret(&self, value: &str) -> bool {
        let trimmed = value.trim();
        let mut added = self.add_global_secret(trimmed);
        if trimmed != value {
            added |= self.add_global_secret(value);
        }
        for scheme in ["bearer", "basic"] {
            if let Some(head) = trimmed.get(..scheme.len())
                && head.eq_ignore_ascii_case(scheme)
            {
                let rest = &trimmed[scheme.len()..];
                if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                    let token = rest.trim();
                    if !token.is_empty() {
                        added |= self.add_global_secret(token);
                    }
                }
            }
        }
        added
    }

    /// Remove every global secret taint (warm-pool worker reset, M8 #176).
    /// Returns the number of taint variants removed.
    pub fn clear_global_secrets(&self) -> usize {
        let mut guard = self.global.write().expect("redactor lock poisoned");
        let removed = guard.variants().len();
        guard.clear();
        removed
    }

    /// Returns `true` if `raw` is currently in the global taint set.
    pub fn is_globally_tainted(&self, raw: &str) -> bool {
        let guard = self.global.read().expect("redactor lock poisoned");
        guard.contains_raw(raw)
    }

    /// Maximum byte length across all currently registered global taint variants (or `0` when empty).
    pub fn max_variant_bytes(&self) -> usize {
        self.global
            .read()
            .expect("redactor lock poisoned")
            .variants()
            .iter()
            .map(String::len)
            .max()
            .unwrap_or(0)
    }

    /// Create a per-iteration [`EphemeralTaintGuard`] that drops its iteration-scoped taints
    /// when dropped.
    pub fn ephemeral_guard(&self) -> EphemeralTaintGuard<'_> {
        EphemeralTaintGuard {
            redactor: self,
            ephemeral: TaintSet::default(),
        }
    }

    /// Scrub all global taints, sensitive inline header lines, and sensitive URL query params
    /// from an arbitrary text payload (JSON, NDJSON, JUnit, Markdown, HTML, stderr, error ring).
    pub fn scrub_str(&self, input: &str) -> String {
        let guard = self.global.read().expect("redactor lock poisoned");
        scrub_text_with_variants(input, guard.variants(), &[])
    }

    /// Scrub a stream-truncated text payload where trailing bytes near the end of `input` may be
    /// an incomplete prefix of a secret sliced off at a byte cap.
    ///
    /// Complete matches anywhere in `input` (including matches crossing `unsafe_start`) are
    /// replaced with `[REDACTED]`, while any unredacted original bytes starting at or after
    /// `unsafe_start` are discarded so a sliced secret tail cannot leak even if earlier shrinking
    /// replacements pull it inside a caller's display limit.
    pub fn scrub_truncated_str(&self, input: &str) -> String {
        let guard = self.global.read().expect("redactor lock poisoned");
        scrub_truncated_text_with_variants(input, guard.variants(), &[])
    }

    /// Scrub a URL string: redacts sensitive query parameters (`key`, `api_key`, `token`, `sig`)
    /// and any globally tainted values.
    pub fn scrub_url(&self, url: &str) -> String {
        self.scrub_str(url)
    }

    /// Scrub a list of `(name, value)` HTTP headers.
    ///
    /// Sensitive header names (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`,
    /// `X-Auth-Token`, `X-OTLP-Key`, case-insensitive) have their entire value replaced with `[REDACTED]`.
    /// All other header values are scrubbed for tainted substrings.
    pub fn scrub_headers(&self, headers: &[(String, String)]) -> Vec<(String, String)> {
        let guard = self.global.read().expect("redactor lock poisoned");
        scrub_headers_with_variants(headers, guard.variants(), &[])
    }

    /// Scrub an [`http::HeaderMap`] in-place.
    pub fn scrub_http_headers(&self, headers: &mut HeaderMap) {
        let guard = self.global.read().expect("redactor lock poisoned");
        scrub_http_headers_with_variants(headers, guard.variants(), &[]);
    }

    /// Taint and scrub an auth JSON payload (`connection_init`, gRPC/WS credentials).
    ///
    /// Only **string** leaves under sensitive keys are tainted and replaced, so numeric metrics
    /// such as `prompt_tokens` survive. Deliberately separate from [`Redactor::scrub_json`], which
    /// must not treat field names as sensitive.
    pub fn taint_and_scrub_auth_json(&self, value: &Value) -> Value {
        let scrubbed = scrub_auth_json(value, false, &mut |secret| {
            self.add_header_secret(secret);
        });
        self.scrub_json(&scrubbed)
    }

    /// Recursively scrub a [`serde_json::Value`] in-place or cloned, redacting sensitive header
    /// object keys and scrubbing all string values.
    pub fn scrub_json(&self, value: &Value) -> Value {
        let guard = self.global.read().expect("redactor lock poisoned");
        scrub_json_with_variants(value, guard.variants(), &[])
    }
}

/// Per-iteration scoped taint guard for `extract` secrets and feeder `sensitive_columns`.
///
/// Ephemeral taints are stored only for the lifetime of this guard and are automatically
/// dropped at the end of the iteration, preventing unbounded memory growth.
#[derive(Debug)]
pub struct EphemeralTaintGuard<'a> {
    redactor: &'a Redactor,
    ephemeral: TaintSet,
}

impl<'a> EphemeralTaintGuard<'a> {
    /// Taint an extracted variable if `is_secret` is `true` or `name` matches
    /// `token|jwt|secret|password|key|cookie` (case-insensitive), also registering any
    /// stripped `Bearer <token>` or `Basic <token>` suffix (`>= 6` chars).
    pub fn taint_extract(&mut self, name: &str, value: &str, is_secret: bool) -> bool {
        if is_secret || is_sensitive_field_name(name) {
            self.add_ephemeral_header_secret(value)
        } else {
            false
        }
    }

    /// Taint a feeder column value if `column` is listed in `sensitive_columns`.
    #[cfg(test)]
    pub(crate) fn taint_feeder_column(
        &mut self,
        column: &str,
        value: &str,
        sensitive_columns: &[String],
    ) -> bool {
        if sensitive_columns.iter().any(|c| c == column) {
            self.ephemeral.insert(value)
        } else {
            false
        }
    }

    /// Unconditionally add an ephemeral secret (`>= 6` chars) for this iteration.
    pub fn add_ephemeral_secret(&mut self, value: &str) -> bool {
        self.ephemeral.insert(value)
    }

    /// Unconditionally add a header/auth secret value (`>= 6` chars) to this iteration's
    /// ephemeral guard, also registering any stripped `Bearer <token>` or `Basic <token>` suffix.
    pub fn add_ephemeral_header_secret(&mut self, value: &str) -> bool {
        let trimmed = value.trim();
        let mut added = self.ephemeral.insert(trimmed);
        if trimmed != value {
            added |= self.ephemeral.insert(value);
        }
        for scheme in ["bearer", "basic"] {
            if let Some(head) = trimmed.get(..scheme.len())
                && head.eq_ignore_ascii_case(scheme)
            {
                let rest = &trimmed[scheme.len()..];
                if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                    let token = rest.trim();
                    if !token.is_empty() {
                        added |= self.ephemeral.insert(token);
                    }
                }
            }
        }
        added
    }

    /// Taint a header secret value (`>= 6` chars) in this iteration's ephemeral guard if
    /// `name` is a sensitive header or sensitive field name, also registering any stripped
    /// `Bearer <token>` or `Basic <token>` suffix (`>= 6` chars).
    pub fn taint_header_secret(&mut self, name: &str, value: &str) -> bool {
        if !is_sensitive_header_name(name) && !is_sensitive_field_name(name) {
            return false;
        }
        self.add_ephemeral_header_secret(value)
    }

    /// Iteration-scoped [`Redactor::taint_and_scrub_auth_json`], for rendered payloads.
    pub fn taint_and_scrub_auth_json(&mut self, value: &Value) -> Value {
        let mut secrets = Vec::new();
        let scrubbed = scrub_auth_json(value, false, &mut |secret| {
            secrets.push(secret.to_string());
        });
        for secret in &secrets {
            self.taint_header_secret("authorization", secret);
        }
        self.scrub_json(&scrubbed)
    }

    /// Scrub arbitrary text using both global and ephemeral taints, sensitive inline headers,
    /// and sensitive URL query parameters.
    pub fn scrub_str(&self, input: &str) -> String {
        let guard = self.redactor.global.read().expect("redactor lock poisoned");
        scrub_text_with_variants(input, guard.variants(), self.ephemeral.variants())
    }

    /// Scrub a stream-truncated text payload using both global and ephemeral taints.
    ///
    /// Complete matches anywhere in `input` (including matches crossing `unsafe_start`) are
    /// replaced with `[REDACTED]`, while any unredacted original bytes starting at or after
    /// `unsafe_start` are discarded so a sliced secret tail cannot leak even if earlier shrinking
    /// replacements pull it inside a caller's display limit.
    pub fn scrub_truncated_str(&self, input: &str) -> String {
        let guard = self.redactor.global.read().expect("redactor lock poisoned");
        scrub_truncated_text_with_variants(input, guard.variants(), self.ephemeral.variants())
    }

    /// Scrub a URL string using both global and ephemeral taints plus query-param scrubbing.
    pub fn scrub_url(&self, url: &str) -> String {
        self.scrub_str(url)
    }

    /// Scrub `(name, value)` HTTP headers using both global and ephemeral taints.
    pub fn scrub_headers(&self, headers: &[(String, String)]) -> Vec<(String, String)> {
        let guard = self.redactor.global.read().expect("redactor lock poisoned");
        scrub_headers_with_variants(headers, guard.variants(), self.ephemeral.variants())
    }

    /// Scrub an [`http::HeaderMap`] using both global and ephemeral taints.
    pub fn scrub_http_headers(&self, headers: &mut HeaderMap) {
        let guard = self.redactor.global.read().expect("redactor lock poisoned");
        scrub_http_headers_with_variants(headers, guard.variants(), self.ephemeral.variants());
    }

    /// Recursively scrub a [`serde_json::Value`] using both global and ephemeral taints.
    pub fn scrub_json(&self, value: &Value) -> Value {
        let guard = self.redactor.global.read().expect("redactor lock poisoned");
        scrub_json_with_variants(value, guard.variants(), self.ephemeral.variants())
    }
}

impl Drop for EphemeralTaintGuard<'_> {
    fn drop(&mut self) {
        self.ephemeral.clear();
    }
}
