//! Bounded global and per-iteration ephemeral secret-value taint `Redactor` choke-point.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, RwLock};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;

/// Replacement token emitted for all scrubbed secrets, headers, and query parameters.
pub const REDACTED: &str = "[REDACTED]";

/// Minimum secret length (in Unicode scalar values) required to enter a taint set.
pub const MIN_TAINT_LEN: usize = 6;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-otlp-key",
    "anthropic-api-key",
    "x-goog-api-key",
    "openai-organization",
    "private-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// Header-name prefixes (lowercase) whose entire family carries cloud credentials or signed
/// request metadata (`x-amz-security-token`, `x-amz-date`, `x-ms-...`).
const SENSITIVE_HEADER_PREFIXES: &[&str] = &["x-amz-", "x-ms-"];

const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "key",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "client_secret",
    "password",
    "sig",
    "signature",
    "webidentitytoken",
    // AWS SigV4 presigned-URL parameters.
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    // GCS V4 signed-URL parameters.
    "x-goog-signature",
    "x-goog-credential",
];

const SENSITIVE_FIELD_SUBSTRINGS: &[&str] =
    &["token", "jwt", "secret", "password", "key", "cookie"];

/// Returns `true` if `name` is a sensitive HTTP header whose value must always be scrubbed.
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&lower.as_str())
        || SENSITIVE_HEADER_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

/// Returns `true` if `name` is a sensitive URL query parameter whose value must be scrubbed.
pub fn is_sensitive_query_param(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_PARAMS.contains(&lower.as_str())
}

/// Returns `true` if an extracted field name matches a sensitive pattern
/// (`token|jwt|secret|password|key|cookie`, case-insensitive).
pub fn is_sensitive_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_FIELD_SUBSTRINGS
        .iter()
        .any(|pat| lower.contains(pat))
}

#[derive(Default, Clone)]
struct TaintSet {
    /// Variants sorted by descending byte length (then lexicographically) so longest matches win.
    variants: Vec<String>,
    seen: BTreeSet<String>,
}

impl TaintSet {
    /// Overwrite every stored secret variant in place before releasing it (ADR-0015).
    fn wipe(&mut self) {
        use zeroize::Zeroize as _;
        for v in &mut self.variants {
            v.zeroize();
        }
        self.variants.clear();
        for mut v in std::mem::take(&mut self.seen) {
            v.zeroize();
        }
    }
}

impl Drop for TaintSet {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for TaintSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaintSet")
            .field(
                "variants",
                &format_args!("[REDACTED; {}]", self.variants.len()),
            )
            .field("seen", &format_args!("[REDACTED; {}]", self.seen.len()))
            .finish()
    }
}

impl TaintSet {
    fn insert(&mut self, raw: &str) -> bool {
        if raw.chars().count() < MIN_TAINT_LEN {
            return false;
        }
        let mut added = false;
        for variant in expand_variants(raw) {
            if !variant.is_empty() && variant != REDACTED && self.seen.insert(variant.clone()) {
                self.variants.push(variant);
                added = true;
            }
        }
        if added {
            self.variants
                .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        }
        added
    }

    fn contains_raw(&self, raw: &str) -> bool {
        self.seen.contains(raw)
    }

    fn variants(&self) -> &[String] {
        &self.variants
    }

    fn clear(&mut self) {
        self.wipe();
    }
}

/// Expand a secret value into raw, URL-encoded, JSON-escaped, and base64 variants.
fn expand_variants(raw: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    out.insert(raw.to_string());

    // URL-encoded variants (percent-encoding NON_ALPHANUMERIC + form-urlencoded).
    out.insert(utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string());
    let form_encoded: String = url::form_urlencoded::byte_serialize(raw.as_bytes()).collect();
    out.insert(form_encoded);

    // JSON-escaped variant (strip surrounding quotes from serde_json::to_string).
    if let Ok(json_quoted) = serde_json::to_string(raw)
        && let Some(inner) = json_quoted
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
    {
        out.insert(inner.to_string());
    }

    // Base64 variants (standard and URL-safe, padded and unpadded).
    let bytes = raw.as_bytes();
    out.insert(STANDARD.encode(bytes));
    out.insert(STANDARD_NO_PAD.encode(bytes));
    out.insert(URL_SAFE.encode(bytes));
    out.insert(URL_SAFE_NO_PAD.encode(bytes));

    out
}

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

fn scrub_text_with_variants(input: &str, global: &[String], ephemeral: &[String]) -> String {
    let mut out = apply_variants(input, global, ephemeral);
    out = scrub_url_userinfo_in_text(&out);
    out = scrub_query_params_in_text(&out);
    out = scrub_inline_headers_in_text(&out);
    out
}

fn scrub_truncated_text_with_variants(
    input: &str,
    global: &[String],
    ephemeral: &[String],
) -> String {
    if global.is_empty() && ephemeral.is_empty() {
        return scrub_text_with_variants(input, global, ephemeral);
    }

    // Merge references and sort longest-first so longer encoded variants match before substrings.
    let mut all: Vec<&str> = Vec::with_capacity(global.len() + ephemeral.len());
    all.extend(global.iter().map(String::as_str));
    all.extend(ephemeral.iter().map(String::as_str));
    all.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    all.dedup();

    let max_v = all.first().map_or(0, |v| v.len());
    if max_v <= 1 {
        return scrub_text_with_variants(input, global, ephemeral);
    }

    // `+ 3` accounts for a split trailing UTF-8 char turned into U+FFFD by `from_utf8_lossy`.
    let mut unsafe_start = input
        .len()
        .saturating_sub(max_v.saturating_sub(1).saturating_add(3));
    while unsafe_start > 0 && !input.is_char_boundary(unsafe_start) {
        unsafe_start -= 1;
    }

    #[derive(Clone, Copy)]
    enum Seg {
        Orig(usize, usize),
        Redacted,
    }

    let mut segments = vec![Seg::Orig(0, input.len())];
    for variant in all {
        let v_len = variant.len();
        let mut next_segments = Vec::with_capacity(segments.len());
        for seg in segments {
            match seg {
                Seg::Redacted => next_segments.push(Seg::Redacted),
                Seg::Orig(start, end) => {
                    let mut cur = start;
                    while let Some(rel) = input[cur..end].find(variant) {
                        let m_start = cur + rel;
                        let m_end = m_start + v_len;
                        if m_start > cur {
                            next_segments.push(Seg::Orig(cur, m_start));
                        }
                        next_segments.push(Seg::Redacted);
                        cur = m_end;
                    }
                    if cur < end {
                        next_segments.push(Seg::Orig(cur, end));
                    }
                }
            }
        }
        segments = next_segments;
    }

    let mut out = String::with_capacity(input.len().min(unsafe_start + REDACTED.len()));
    for seg in segments {
        match seg {
            Seg::Redacted => out.push_str(REDACTED),
            Seg::Orig(start, end) => {
                if end <= unsafe_start {
                    out.push_str(&input[start..end]);
                } else {
                    if start < unsafe_start {
                        let mut safe_end = unsafe_start;
                        while safe_end > start && !input.is_char_boundary(safe_end) {
                            safe_end -= 1;
                        }
                        out.push_str(&input[start..safe_end]);
                    }
                    break;
                }
            }
        }
    }
    out = scrub_url_userinfo_in_text(&out);
    out = scrub_query_params_in_text(&out);
    out = scrub_inline_headers_in_text(&out);
    out
}

fn is_url_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

/// Scrub URL authority userinfo (`scheme://user[:pass]@host`) in arbitrary text.
fn scrub_url_userinfo_in_text(input: &str) -> String {
    if !input.contains("://") || !input.contains('@') {
        return input.to_string();
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"://") && i > 0 {
            let mut scheme_start = i;
            while scheme_start > 0 && is_url_scheme_char(bytes[scheme_start - 1]) {
                scheme_start -= 1;
            }
            let valid_scheme = scheme_start < i
                && bytes[scheme_start].is_ascii_alphabetic()
                && (scheme_start == 0 || !is_url_scheme_char(bytes[scheme_start - 1]));

            if valid_scheme {
                let auth_start = i + 3;
                let auth_end = input[auth_start..]
                    .find(|c: char| {
                        c == '/'
                            || c == '\\'
                            || c == '?'
                            || c == '#'
                            || c.is_whitespace()
                            || c == '"'
                            || c == '\''
                            || c == ')'
                            || c == '>'
                            || c == '<'
                    })
                    .map_or(input.len(), |rel| auth_start + rel);

                if let Some(at_rel) = input[auth_start..auth_end].rfind('@') {
                    let at_abs = auth_start + at_rel;
                    if at_abs > auth_start {
                        out.push_str("://");
                        out.push_str(REDACTED);
                        i = at_abs;
                        continue;
                    }
                }
            }
        }
        let next_char_len = input[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&input[i..i + next_char_len]);
        i += next_char_len;
    }

    out
}

fn apply_variants(input: &str, global: &[String], ephemeral: &[String]) -> String {
    if global.is_empty() && ephemeral.is_empty() {
        return input.to_string();
    }

    // Merge references and sort longest-first so longer encoded variants match before substrings.
    let mut all: Vec<&str> = Vec::with_capacity(global.len() + ephemeral.len());
    all.extend(global.iter().map(String::as_str));
    all.extend(ephemeral.iter().map(String::as_str));
    all.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    all.dedup();

    let mut result = input.to_string();
    for variant in all {
        if result.contains(variant) {
            result = result.replace(variant, REDACTED);
        }
    }
    result
}

/// Scrub sensitive URL query parameters (see [`is_sensitive_query_param`]) in arbitrary text.
fn scrub_query_params_in_text(input: &str) -> String {
    if !input.contains('?') && !input.contains('&') {
        return input.to_string();
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let ch = bytes[i];
        if (ch == b'?' || ch == b'&')
            && let Some((name_end, val_end)) = match_sensitive_query_param(input, i + 1)
        {
            out.push_str(&input[i..=name_end]);
            out.push_str(REDACTED);
            i = val_end;
            continue;
        }
        let next_char_len = input[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&input[i..i + next_char_len]);
        i += next_char_len;
    }

    out
}

/// If `input[start..]` begins with `<sensitive_param>=<value>`, returns `(eq_index, value_end)`.
fn match_sensitive_query_param(input: &str, start: usize) -> Option<(usize, usize)> {
    let rest = input.get(start..)?;
    let eq_rel = rest.find('=')?;
    let param_name = &rest[..eq_rel];
    if param_name.is_empty()
        || !param_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        || !is_sensitive_query_param(param_name)
    {
        return None;
    }

    let eq_idx = start + eq_rel;
    let val_start = eq_idx + 1;
    let val_end = input[val_start..]
        .find(|c: char| {
            c == '&'
                || c == '#'
                || c.is_whitespace()
                || c == '"'
                || c == '\''
                || c == ')'
                || c == '>'
                || c == '<'
        })
        .map_or(input.len(), |rel| val_start + rel);

    Some((eq_idx, val_end))
}

/// Scrub inline HTTP header lines (`Authorization: ...`, `Cookie: ...`, etc.) in multi-line text.
fn scrub_inline_headers_in_text(input: &str) -> String {
    if !input.contains(':') {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        let (content, newline) = if let Some(stripped) = line.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = line.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (line, "")
        };

        if let Some(colon_idx) = content.find(':') {
            let header_name = &content[..colon_idx];
            if !header_name.trim().is_empty() && is_sensitive_header_name(header_name) {
                out.push_str(header_name);
                out.push_str(": ");
                out.push_str(REDACTED);
                out.push_str(newline);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

fn scrub_headers_with_variants(
    headers: &[(String, String)],
    global: &[String],
    ephemeral: &[String],
) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            if is_sensitive_header_name(name) {
                (name.clone(), REDACTED.to_string())
            } else {
                (
                    name.clone(),
                    scrub_text_with_variants(value, global, ephemeral),
                )
            }
        })
        .collect()
}

fn scrub_http_headers_with_variants(
    headers: &mut HeaderMap,
    global: &[String],
    ephemeral: &[String],
) {
    let keys: Vec<_> = headers.keys().cloned().collect();
    for key in keys {
        if is_sensitive_header_name(key.as_str()) {
            if let http::header::Entry::Occupied(mut occ) = headers.entry(&key) {
                occ.insert(HeaderValue::from_static(REDACTED));
            }
        } else if let http::header::Entry::Occupied(occ) = headers.entry(&key) {
            let new_vals: Vec<HeaderValue> = occ
                .iter()
                .map(|val| match val.to_str() {
                    Ok(s) => {
                        let scrubbed = scrub_text_with_variants(s, global, ephemeral);
                        HeaderValue::from_str(&scrubbed)
                            .unwrap_or_else(|_| HeaderValue::from_static(REDACTED))
                    }
                    Err(_) => HeaderValue::from_static(REDACTED),
                })
                .collect();
            occ.remove_entry();
            for val in new_vals {
                headers.append(key.clone(), val);
            }
        }
    }
}

/// Replace string leaves under sensitive keys, reporting each replaced value to `on_secret`.
fn scrub_auth_json(
    value: &Value,
    under_sensitive_key: bool,
    on_secret: &mut dyn FnMut(&str),
) -> Value {
    match value {
        Value::String(s) if under_sensitive_key => {
            on_secret(s);
            Value::String(REDACTED.to_string())
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| scrub_auth_json(item, under_sensitive_key, on_secret))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, child)| {
                    let sensitive = under_sensitive_key
                        || is_sensitive_header_name(key)
                        || is_sensitive_field_name(key);
                    (key.clone(), scrub_auth_json(child, sensitive, on_secret))
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn scrub_json_with_variants(value: &Value, global: &[String], ephemeral: &[String]) -> Value {
    match value {
        Value::String(s) => Value::String(scrub_text_with_variants(s, global, ephemeral)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| scrub_json_with_variants(item, global, ephemeral))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_header_name(k) {
                    out.insert(k.clone(), Value::String(REDACTED.to_string()));
                } else {
                    out.insert(k.clone(), scrub_json_with_variants(v, global, ephemeral));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
#[path = "taint_tests.rs"]
mod tests;
