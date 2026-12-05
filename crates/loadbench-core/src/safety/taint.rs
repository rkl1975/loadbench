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
    /// The last [`Redactor`] clone wipes the shared taint set eagerly; [`TaintSet`]'s own `Drop`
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
    pub fn with_public_env<I, S>(public_env: I) -> Self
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
    pub fn add_env_secret(&self, name: &str, value: &str) -> bool {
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
        let variants = guard.variants();
        let max_v = variants.iter().map(String::len).max().unwrap_or(0);
        if max_v <= 1 {
            return scrub_text_with_variants(input, variants, &[]);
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
        for variant in variants {
            let v_len = variant.len();
            let mut next_segments = Vec::with_capacity(segments.len());
            for seg in segments {
                match seg {
                    Seg::Redacted => next_segments.push(Seg::Redacted),
                    Seg::Orig(start, end) => {
                        let mut cur = start;
                        while let Some(rel) = input[cur..end].find(variant.as_str()) {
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
    pub fn taint_feeder_column(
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
mod tests {

    #[test]
    fn m9_150_hyphenated_s3_and_gcs_query_params_are_scrubbed() {
        let r = Redactor::new();
        let url = "https://bucket.s3.us-east-1.amazonaws.com/k.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256\
                   &X-Amz-Credential=AKIDEXAMPLE%2F20240101%2Fus-east-1%2Fs3%2Faws4_request\
                   &X-Amz-Security-Token=sts-session-not-real&X-Amz-Signature=deadbeefnotreal\
                   &x-goog-signature=goog-sig-not-real&X-Goog-Credential=svc%40p.iam\
                   &sig=az-sig-not-real&sv=2021-08-06";
        let out = r.scrub_url(url);
        for secret in [
            "AKIDEXAMPLE%2F20240101",
            "sts-session-not-real",
            "deadbeefnotreal",
            "goog-sig-not-real",
            "svc%40p.iam",
            "az-sig-not-real",
        ] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        // Non-sensitive parameters survive.
        assert!(out.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"), "{out}");
        assert!(out.contains("sv=2021-08-06"), "{out}");
        for name in [
            "x-amz-signature",
            "X-Amz-Credential",
            "x-amz-security-token",
            "x-goog-signature",
            "X-Goog-Credential",
            "sig",
        ] {
            assert!(is_sensitive_query_param(name), "{name}");
        }
        // Hyphenated header families stay sensitive.
        for name in [
            "x-amz-security-token",
            "X-Amz-Date",
            "x-ms-date",
            "x-ms-version",
        ] {
            assert!(is_sensitive_header_name(name), "{name}");
        }
    }

    #[test]
    fn m9_150_oauth_and_sts_secrets_are_tainted() {
        let r = Redactor::new();
        assert!(r.add_header_secret("Bearer ya29.gcs-token-not-real"));
        assert!(r.add_global_secret("sts-secret-key-not-real"));
        let out = r.scrub_str(
            "token ya29.gcs-token-not-real and key sts-secret-key-not-real in an error message",
        );
        assert!(!out.contains("ya29.gcs-token-not-real"), "{out}");
        assert!(!out.contains("sts-secret-key-not-real"), "{out}");
    }

    #[test]
    fn redactor_and_taint_set_debug_never_print_secrets() {
        let r = Redactor::new();
        assert!(r.add_global_secret("oauth2-secret-not-real-value"));
        let dbg = format!("{r:?} {r:#?}");
        assert!(!dbg.contains("oauth2-secret-not-real-value"), "{dbg}");
        assert!(dbg.contains("global: [REDACTED; "), "{dbg}");
    }

    #[test]
    fn taint_set_wipe_clears_all_variants() {
        let mut set = TaintSet::default();
        set.variants.push("variant-not-real".to_string());
        set.seen.insert("seen-not-real".to_string());
        set.wipe();
        assert!(set.variants.is_empty());
        assert!(set.seen.is_empty());
        // Dropping clones after a wipe is a no-op and must not panic.
        let r = Redactor::new();
        r.add_global_secret("clone-shared-secret-not-real");
        let clone = r.clone();
        drop(r);
        assert_eq!(
            clone.scrub_str("x clone-shared-secret-not-real y"),
            format!("x {REDACTED} y"),
            "earlier clone drops must not wipe the shared taint set"
        );
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn short_and_public_env_vars_are_not_tainted() {
        let redactor = Redactor::with_public_env(["PUBLIC_REGION", "LOG_LEVEL"]);

        // Short < 6 chars is ignored even if not in public_env.
        assert!(!redactor.add_env_secret("ENV", "dev"));
        assert!(!redactor.add_env_secret("SHORT", "12345"));
        // public_env keys are ignored even if >= 6 chars.
        assert!(!redactor.add_env_secret("PUBLIC_REGION", "us-east-1"));
        assert!(!redactor.add_env_secret("LOG_LEVEL", "verbose_debug"));
        // Sensitive >= 6 chars is tainted.
        assert!(redactor.add_env_secret("API_SECRET", "supersecret123"));

        let payload = "env=dev region=us-east-1 level=verbose_debug secret=supersecret123";
        let scrubbed = redactor.scrub_str(payload);
        assert_eq!(
            scrubbed,
            "env=dev region=us-east-1 level=verbose_debug secret=[REDACTED]"
        );
    }

    #[test]
    fn raw_url_json_and_base64_variants_are_redacted() {
        let redactor = Redactor::new();
        let secret = "sec\"ret+val/123";
        assert!(redactor.add_env_secret("API_SECRET", secret));

        let url_encoded = utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string();
        let json_escaped = serde_json::to_string(secret)
            .unwrap()
            .trim_matches('"')
            .to_string();
        let b64_std = STANDARD.encode(secret.as_bytes());
        let b64_url = URL_SAFE_NO_PAD.encode(secret.as_bytes());

        let input = format!(
            "raw={secret} url={url_encoded} json={json_escaped} b64={b64_std} b64u={b64_url}"
        );
        let scrubbed = redactor.scrub_str(&input);
        assert_eq!(
            scrubbed,
            "raw=[REDACTED] url=[REDACTED] json=[REDACTED] b64=[REDACTED] b64u=[REDACTED]"
        );
    }

    #[test]
    fn sensitive_headers_and_query_params_are_scrubbed() {
        let redactor = Redactor::new();

        let headers = vec![
            ("Authorization".to_string(), "Bearer abc123xyz".to_string()),
            ("cookie".to_string(), "session=xyz".to_string()),
            ("Set-Cookie".to_string(), "sid=999; HttpOnly".to_string()),
            ("X-API-Key".to_string(), "key_123456".to_string()),
            ("X-Auth-Token".to_string(), "tok_987654".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let scrubbed = redactor.scrub_headers(&headers);
        assert_eq!(
            scrubbed,
            vec![
                ("Authorization".to_string(), "[REDACTED]".to_string()),
                ("cookie".to_string(), "[REDACTED]".to_string()),
                ("Set-Cookie".to_string(), "[REDACTED]".to_string()),
                ("X-API-Key".to_string(), "[REDACTED]".to_string()),
                ("X-Auth-Token".to_string(), "[REDACTED]".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ]
        );

        let mut hmap = HeaderMap::new();
        hmap.insert(
            "Authorization",
            HeaderValue::from_static("Bearer topsecret"),
        );
        hmap.insert("X-Request-Id", HeaderValue::from_static("req-42"));
        redactor.scrub_http_headers(&mut hmap);
        assert_eq!(hmap.get("Authorization").unwrap(), "[REDACTED]");
        assert_eq!(hmap.get("X-Request-Id").unwrap(), "req-42");

        let url = "https://api.example.com/v1/items?key=k123&api_key=ak456&token=t789&sig=s000&page=2#top";
        assert_eq!(
            redactor.scrub_url(url),
            "https://api.example.com/v1/items?key=[REDACTED]&api_key=[REDACTED]&token=[REDACTED]&sig=[REDACTED]&page=2#top"
        );
    }

    #[test]
    fn ephemeral_guard_scrubs_extract_and_feeder_and_drops_on_scope_exit() {
        let redactor = Redactor::new();
        assert!(redactor.add_env_secret("API_SECRET", "supersecret123"));

        {
            let mut guard = redactor.ephemeral_guard();
            // secret: true
            assert!(guard.taint_extract("session_id", "jwt_abc987", true));
            // secret: false, but sensitive name pattern
            assert!(guard.taint_extract("refreshToken", "ref_tok_555666", false));
            // non-secret extract
            assert!(!guard.taint_extract("user_id", "user_424242", false));
            // feeder sensitive column
            let sensitive_cols = vec!["ssn".to_string()];
            assert!(guard.taint_feeder_column("ssn", "123-45-6789", &sensitive_cols));
            assert!(!guard.taint_feeder_column("email", "alice@example.com", &sensitive_cols));

            let body = "api=supersecret123 jwt=jwt_abc987 ref=ref_tok_555666 uid=user_424242 ssn=123-45-6789";
            assert_eq!(
                guard.scrub_str(body),
                "api=[REDACTED] jwt=[REDACTED] ref=[REDACTED] uid=user_424242 ssn=[REDACTED]"
            );
        }

        // After EphemeralTaintGuard is dropped, ephemeral taints are gone, global remains.
        let after = "api=supersecret123 jwt=jwt_abc987 ssn=123-45-6789";
        assert_eq!(
            redactor.scrub_str(after),
            "api=[REDACTED] jwt=jwt_abc987 ssn=123-45-6789"
        );
        assert!(!redactor.is_globally_tainted("jwt_abc987"));
    }

    #[test]
    fn ac_all_sinks_redacted_with_global_and_ephemeral_taints() {
        let redactor = Redactor::with_public_env(["ENV"]);
        assert!(!redactor.add_env_secret("ENV", "dev"));
        assert!(redactor.add_env_secret("API_SECRET", "supersecret123"));
        assert!(redactor.add_global_secret("auth_setup_secret_99"));

        let mut guard = redactor.ephemeral_guard();
        assert!(guard.taint_extract("auth_jwt", "jwt_abc987", true));

        let b64_api = STANDARD.encode(b"supersecret123");
        let b64_jwt = STANDARD.encode(b"jwt_abc987");

        // 1. JSON sink
        let json_payload = json!({
            "headers": {
                "Authorization": "Bearer jwt_abc987",
                "Cookie": "session=supersecret123",
                "Accept": "application/json"
            },
            "body": format!("leaked supersecret123 and {b64_jwt} and auth_setup_secret_99"),
            "url": "https://target.example.com/login?token=jwt_abc987&ok=1"
        });
        let scrubbed_json = guard.scrub_json(&json_payload);
        assert_eq!(scrubbed_json["headers"]["Authorization"], "[REDACTED]");
        assert_eq!(scrubbed_json["headers"]["Cookie"], "[REDACTED]");
        assert_eq!(scrubbed_json["headers"]["Accept"], "application/json");
        assert_eq!(
            scrubbed_json["body"],
            "leaked [REDACTED] and [REDACTED] and [REDACTED]"
        );
        assert_eq!(
            scrubbed_json["url"],
            "https://target.example.com/login?token=[REDACTED]&ok=1"
        );

        // 2. NDJSON sink
        let ndjson = format!(
            "{{\"err\":\"supersecret123\",\"b64\":\"{b64_api}\"}}\n{{\"jwt\":\"jwt_abc987\"}}\n"
        );
        assert_eq!(
            guard.scrub_str(&ndjson),
            "{\"err\":\"[REDACTED]\",\"b64\":\"[REDACTED]\"}\n{\"jwt\":\"[REDACTED]\"}\n"
        );

        // 3. JUnit XML sink
        let junit =
            "<failure message=\"supersecret123\">Authorization: Bearer jwt_abc987</failure>";
        assert_eq!(
            guard.scrub_str(junit),
            "<failure message=\"[REDACTED]\">Authorization: Bearer [REDACTED]</failure>"
        );

        // 4. Markdown sink
        let markdown =
            "| Error | `supersecret123` | `jwt_abc987` |\nAuthorization: Bearer raw_tok\n";
        assert_eq!(
            guard.scrub_str(markdown),
            "| Error | `[REDACTED]` | `[REDACTED]` |\nAuthorization: [REDACTED]\n"
        );

        // 5. HTML sink
        let html = format!("<pre>supersecret123 {b64_api} jwt_abc987</pre>");
        assert_eq!(
            guard.scrub_str(&html),
            "<pre>[REDACTED] [REDACTED] [REDACTED]</pre>"
        );

        // 6. stderr sink
        let stderr = "ERROR request failed: Cookie: session=abc; body=supersecret123 jwt_abc987";
        assert_eq!(
            guard.scrub_str(stderr),
            "ERROR request failed: Cookie: session=abc; body=[REDACTED] [REDACTED]"
        );

        // 7. Error ring buffer sink
        let ring_entry = "GET https://example.com/v1?api_key=supersecret123\nCookie: sid=jwt_abc987\nBody: jwt_abc987";
        assert_eq!(
            guard.scrub_str(ring_entry),
            "GET https://example.com/v1?api_key=[REDACTED]\nCookie: [REDACTED]\nBody: [REDACTED]"
        );
    }

    #[test]
    fn x_otlp_key_is_sensitive_header_and_scrubbed_regardless_of_length() {
        assert!(is_sensitive_header_name("x-otlp-key"));
        assert!(is_sensitive_header_name("X-OTLP-KEY"));

        let redactor = Redactor::new();
        let headers = vec![
            ("X-OTLP-Key".to_string(), "abc".to_string()),
            (
                "Content-Type".to_string(),
                "application/x-protobuf".to_string(),
            ),
        ];
        let scrubbed = redactor.scrub_headers(&headers);
        assert_eq!(
            scrubbed,
            vec![
                ("X-OTLP-Key".to_string(), "[REDACTED]".to_string()),
                (
                    "Content-Type".to_string(),
                    "application/x-protobuf".to_string()
                ),
            ]
        );

        let mut hmap = HeaderMap::new();
        hmap.insert("x-otlp-key", HeaderValue::from_static("tiny"));
        redactor.scrub_http_headers(&mut hmap);
        assert_eq!(hmap.get("x-otlp-key").unwrap(), "[REDACTED]");

        let json = json!({ "x-otlp-key": "xyz", "ok": "val" });
        let scrubbed_json = redactor.scrub_json(&json);
        assert_eq!(scrubbed_json["x-otlp-key"], "[REDACTED]");
        assert_eq!(scrubbed_json["ok"], "val");

        let inline = "POST /v1/metrics\nX-OTLP-Key: short_val\nHost: otel";
        assert_eq!(
            redactor.scrub_str(inline),
            "POST /v1/metrics\nX-OTLP-Key: [REDACTED]\nHost: otel"
        );
    }

    #[test]
    fn add_header_secret_registers_bearer_and_basic_tokens() {
        let redactor = Redactor::new();
        assert!(redactor.add_header_secret("Bearer prom_tok_987654"));
        assert!(redactor.add_header_secret("basic dXNlcjpwYXNzMTIz"));
        assert!(!redactor.add_header_secret("short"));
        // "Bearer abc" has >= 6 chars as a full header value, while "abc" (< 6 chars) is not tainted.
        assert!(redactor.add_header_secret("Bearer abc"));
        assert!(!redactor.is_globally_tainted("abc"));
        assert_eq!(redactor.scrub_str("abc"), "abc");

        let msg = "failed with token prom_tok_987654 and basic dXNlcjpwYXNzMTIz";
        let scrubbed = redactor.scrub_str(msg);
        assert!(!scrubbed.contains("prom_tok_987654"));
        assert!(!scrubbed.contains("dXNlcjpwYXNzMTIz"));
        assert_eq!(scrubbed, "failed with token [REDACTED] and [REDACTED]");
    }

    #[test]
    fn ephemeral_guard_taint_header_secret_registers_sensitive_headers_and_bearer_tokens() {
        let redactor = Redactor::new();
        {
            let mut guard = redactor.ephemeral_guard();
            assert!(!guard.taint_header_secret("Content-Type", "application/json"));
            assert!(guard.taint_header_secret("Authorization", "Bearer hook_secret_tok_123"));
            assert!(guard.taint_header_secret("X-Custom-Token", "tok_val_987654"));

            let text = "err with hook_secret_tok_123 and tok_val_987654 and application/json";
            assert_eq!(
                guard.scrub_str(text),
                "err with [REDACTED] and [REDACTED] and application/json"
            );
        }
        // Ephemeral header taints must clear on drop.
        assert_eq!(
            redactor.scrub_str("hook_secret_tok_123 tok_val_987654"),
            "hook_secret_tok_123 tok_val_987654"
        );
    }

    #[test]
    fn proxy_authorization_is_sensitive_header_and_scrubbed() {
        assert!(is_sensitive_header_name("proxy-authorization"));
        assert!(is_sensitive_header_name("Proxy-Authorization"));

        let redactor = Redactor::new();
        let headers = vec![
            (
                "Proxy-Authorization".to_string(),
                "Basic dXNlcjpwYXNz".to_string(),
            ),
            ("Host".to_string(), "proxy.internal".to_string()),
        ];
        assert_eq!(
            redactor.scrub_headers(&headers),
            vec![
                ("Proxy-Authorization".to_string(), "[REDACTED]".to_string()),
                ("Host".to_string(), "proxy.internal".to_string()),
            ]
        );

        let mut hmap = HeaderMap::new();
        hmap.insert(
            "proxy-authorization",
            HeaderValue::from_static("Bearer proxytok"),
        );
        redactor.scrub_http_headers(&mut hmap);
        assert_eq!(hmap.get("proxy-authorization").unwrap(), "[REDACTED]");

        let inline = "GET / HTTP/1.1\nProxy-Authorization: Basic secret123\nHost: example.com";
        assert_eq!(
            redactor.scrub_str(inline),
            "GET / HTTP/1.1\nProxy-Authorization: [REDACTED]\nHost: example.com"
        );
    }

    #[test]
    fn url_userinfo_is_scrubbed_while_paths_and_emails_are_preserved() {
        let redactor = Redactor::new();
        assert_eq!(
            redactor.scrub_url("https://svc:pw@api.example.com/v1?api_key=abc&ok=1"),
            "https://[REDACTED]@api.example.com/v1?api_key=[REDACTED]&ok=1"
        );
        assert_eq!(
            redactor.scrub_url("https://tok_only@api.example.com:8443/v1"),
            "https://[REDACTED]@api.example.com:8443/v1"
        );
        assert_eq!(
            redactor.scrub_str("GET https://u:p@api.example.com/users/alice@example.com failed"),
            "GET https://[REDACTED]@api.example.com/users/alice@example.com failed"
        );
        assert_eq!(
            redactor.scrub_str("contact alice@example.com for access"),
            "contact alice@example.com for access"
        );
    }

    #[test]
    fn auth_json_scrubs_only_string_leaves_under_sensitive_keys() {
        use serde_json::json;
        let payload = json!({
            "authorization": "Bearer init-secret-123",
            "nested": { "api_key": ["list-secret-456", 7], "region": "us" },
            "token": { "value": "deep-secret-789", "ttl": 30, "ok": true },
            "prompt_tokens": 1200,
            "pin_token": "abc"
        });
        let redactor = Redactor::new();
        assert_eq!(
            redactor.taint_and_scrub_auth_json(&payload),
            json!({
                "authorization": REDACTED,
                "nested": { "api_key": [REDACTED, 7], "region": "us" },
                "token": { "value": REDACTED, "ttl": 30, "ok": true },
                "prompt_tokens": 1200,
                "pin_token": REDACTED
            })
        );
        // Values stay tainted everywhere, including without their auth scheme.
        for secret in ["init-secret-123", "list-secret-456", "deep-secret-789"] {
            assert_eq!(redactor.scrub_str(secret), REDACTED);
        }

        let scoped = Redactor::new();
        {
            let mut guard = scoped.ephemeral_guard();
            guard.taint_and_scrub_auth_json(&payload);
            assert_eq!(guard.scrub_str("init-secret-123"), REDACTED);
        }
        assert_eq!(scoped.scrub_str("init-secret-123"), "init-secret-123");
    }

    #[test]
    fn global_json_scrub_keeps_numeric_token_metrics() {
        use serde_json::json;
        let redactor = Redactor::new();
        redactor.taint_and_scrub_auth_json(&json!({ "token": "some-secret-value" }));
        let usage = json!({
            "prompt_tokens": 1200,
            "completion_tokens": 34,
            "reasoning_tokens": 5,
            "note_token": "not a tainted value"
        });
        assert_eq!(redactor.scrub_json(&usage), usage);
        assert_eq!(redactor.ephemeral_guard().scrub_json(&usage), usage);
    }

    #[test]
    fn taint_extract_strips_bearer_and_basic_prefixes() {
        let redactor = Redactor::new();
        let mut guard = redactor.ephemeral_guard();
        assert!(guard.taint_extract("opaque_hdr", "Bearer bare_bearer_secret_99", true));
        assert!(guard.taint_extract("auth_token", "Basic bare_basic_secret_88", false));
        assert_eq!(
            guard.scrub_str("tok=bare_bearer_secret_99 basic=bare_basic_secret_88"),
            "tok=[REDACTED] basic=[REDACTED]"
        );
    }

    #[test]
    fn sensitive_header_names_cover_cloud_and_llm_families() {
        for name in [
            "Authorization",
            "proxy-authorization",
            "Cookie",
            "set-cookie",
            "X-Api-Key",
            "x-auth-token",
            "x-otlp-key",
            "Anthropic-Api-Key",
            "x-goog-api-key",
            "OpenAI-Organization",
            "x-amz-security-token",
            "X-Amz-Date",
            "x-amz-content-sha256",
            "x-ms-blob-sas",
            "X-MS-Client-Principal",
        ] {
            assert!(is_sensitive_header_name(name), "{name} must be sensitive");
        }
        for name in [
            "content-type",
            "accept",
            "user-agent",
            "x-request-id",
            "x-amzn-trace",
            "openai-project",
            "anthropic-version",
        ] {
            assert!(
                !is_sensitive_header_name(name),
                "{name} must not be sensitive"
            );
        }
    }

    /// The four LLM credential headers named by #121.
    const LLM_HEADERS: [(&str, &str); 4] = [
        ("x-api-key", "test-key-not-real-anthropic"),
        ("anthropic-api-key", "test-key-not-real-legacy"),
        ("x-goog-api-key", "test-key-not-real-gemini"),
        ("OpenAI-Organization", "org-test-not-real"),
    ];

    #[test]
    fn llm_credential_headers_are_scrubbed_from_every_redactor_sink() {
        let redactor = Redactor::new();
        for (name, _) in LLM_HEADERS {
            assert!(is_sensitive_header_name(name), "{name}");
            assert!(
                is_sensitive_header_name(&name.to_ascii_uppercase()),
                "{name}"
            );
        }

        // Header-pair sink (error ring request/response headers).
        let mut pairs: Vec<(String, String)> = LLM_HEADERS
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect();
        pairs.push(("content-type".to_string(), "application/json".to_string()));
        let scrubbed = redactor.scrub_headers(&pairs);
        for (i, (name, value)) in scrubbed.iter().enumerate() {
            if i < LLM_HEADERS.len() {
                assert_eq!(value, REDACTED, "{name}");
            } else {
                assert_eq!(value, "application/json");
            }
        }

        // `HeaderMap` sink (transport / telemetry exporters).
        let mut hmap = HeaderMap::new();
        for (name, value) in LLM_HEADERS {
            hmap.insert(
                http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
        }
        redactor.scrub_http_headers(&mut hmap);
        for (name, _) in LLM_HEADERS {
            assert_eq!(hmap.get(name).unwrap(), REDACTED, "{name}");
        }

        // JSON sink (reports, MCP results).
        let mut obj = serde_json::Map::new();
        for (name, value) in LLM_HEADERS {
            obj.insert(name.to_string(), Value::String(value.to_string()));
        }
        let scrubbed_json = redactor.scrub_json(&Value::Object(obj));
        for (name, value) in LLM_HEADERS {
            assert_eq!(scrubbed_json[name], REDACTED, "{name}");
            assert!(!scrubbed_json.to_string().contains(value), "{name}");
        }

        // Inline text sink (stderr, JUnit, Markdown, error messages).
        let inline: String = LLM_HEADERS
            .iter()
            .map(|(n, v)| format!("{n}: {v}\n"))
            .collect();
        let scrubbed_text = redactor.scrub_str(&inline);
        for (name, value) in LLM_HEADERS {
            assert!(!scrubbed_text.contains(value), "{name}: {scrubbed_text}");
            assert!(
                scrubbed_text.contains(&format!("{name}: {REDACTED}")),
                "{name}: {scrubbed_text}"
            );
        }
    }

    #[test]
    fn llm_credential_header_values_are_tainted_for_free_text_sinks() {
        let redactor = Redactor::new();
        let mut guard = redactor.ephemeral_guard();
        for (name, value) in LLM_HEADERS {
            assert!(guard.taint_header_secret(name, value), "{name}");
        }
        // A provider echoing the credential back in an error body must not leak it.
        let body = LLM_HEADERS
            .iter()
            .map(|(_, v)| format!("invalid credential {v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let scrubbed = guard.scrub_str(&body);
        for (_, value) in LLM_HEADERS {
            assert!(!scrubbed.contains(value), "{scrubbed}");
        }
        assert_eq!(scrubbed.matches(REDACTED).count(), LLM_HEADERS.len());
    }

    #[test]
    fn clear_global_secrets_wipes_every_variant() {
        let redactor = Redactor::new();
        let secret = "sec\"ret+val/123";
        assert!(redactor.add_env_secret("API_SECRET", secret));
        assert!(redactor.add_global_secret("another_secret_456"));
        assert!(redactor.is_globally_tainted(secret));
        assert!(redactor.scrub_str(secret).contains(REDACTED));

        let removed = redactor.clear_global_secrets();
        assert!(removed >= 2);
        assert!(!redactor.is_globally_tainted(secret));
        assert!(!redactor.is_globally_tainted("another_secret_456"));
        assert_eq!(redactor.scrub_str(secret), secret);
        assert_eq!(redactor.clear_global_secrets(), 0);
        // Re-adding after a clear works (seen-set was reset too).
        assert!(redactor.add_global_secret("another_secret_456"));
    }

    #[test]
    fn h2_taint_set_clear_and_ephemeral_drop_wipe_variants() {
        let mut set = TaintSet::default();
        assert!(set.insert("ephemeral-secret-not-real"));
        assert!(!set.variants().is_empty());
        assert!(set.contains_raw("ephemeral-secret-not-real"));

        // Verify TaintSet::clear() delegates to wipe() and leaves no variants/seen behind.
        set.clear();
        assert!(set.variants().is_empty());
        assert_eq!(set.variants.len(), 0);
        assert!(!set.contains_raw("ephemeral-secret-not-real"));
        assert!(set.seen.is_empty());

        // Verify EphemeralTaintGuard::drop() wipes ephemeral taints while leaving global taints.
        let redactor = Redactor::new();
        assert!(redactor.add_global_secret("global-secret-not-real"));
        {
            let mut guard = redactor.ephemeral_guard();
            assert!(guard.add_ephemeral_secret("iter-ephemeral-secret"));
            assert_eq!(guard.scrub_str("iter-ephemeral-secret"), REDACTED);
        }
        assert_eq!(
            redactor.scrub_str("iter-ephemeral-secret global-secret-not-real"),
            format!("iter-ephemeral-secret {REDACTED}")
        );

        // Verify Redactor::clear_global_secrets() wipes all global variants cleanly.
        assert!(redactor.clear_global_secrets() > 0);
        assert_eq!(
            redactor.scrub_str("global-secret-not-real"),
            "global-secret-not-real"
        );
        assert!(!redactor.is_globally_tainted("global-secret-not-real"));
    }

    #[test]
    fn h5_web_identity_token_query_param_is_scrubbed() {
        assert!(is_sensitive_query_param("webidentitytoken"));
        assert!(is_sensitive_query_param("WebIdentityToken"));
        let r = Redactor::new();
        let url = "https://sts.us-east-1.amazonaws.com/?Action=AssumeRoleWithWebIdentity&RoleArn=arn%3Aaws%3Aiam%3A%3A123%3Arole%2Fr&WebIdentityToken=eyJhbGciOiJSUzI1NiJ9.secret.sig&Version=2011-06-15";
        let scrubbed = r.scrub_url(url);
        assert!(!scrubbed.contains("eyJhbGciOiJSUzI1NiJ9"), "{scrubbed}");
        assert!(
            scrubbed.contains("WebIdentityToken=[REDACTED]"),
            "{scrubbed}"
        );
        assert!(scrubbed.contains("Action=AssumeRoleWithWebIdentity"));
    }

    #[test]
    fn max_variant_bytes_tracks_longest_registered_variant() {
        let r = Redactor::new();
        assert_eq!(r.max_variant_bytes(), 0);
        assert!(r.add_global_secret("secret_value_123"));
        let max_len = r.max_variant_bytes();
        // Base64 / percent-encoded variants are at least as long as the raw 16-byte secret.
        assert!(max_len >= "secret_value_123".len(), "got {max_len}");
        r.clear_global_secrets();
        assert_eq!(r.max_variant_bytes(), 0);
    }

    #[test]
    fn scrub_truncated_str_redacts_crossing_secret_and_drops_sliced_tail() {
        let sec_a = format!("sk_alpha_{}", "a".repeat(91));
        let sec_b = format!("sk_beta_{}", "b".repeat(92));
        let r = Redactor::new();
        assert!(r.add_global_secret(&sec_a));
        assert!(r.add_global_secret(&sec_b));

        // Case 1: `sec_a` crosses `unsafe_start` (redacted intact), sliced `sec_b` starts after
        // `unsafe_start` (dropped cleanly, zero prefix leaked).
        let compact = format!("0123456789{sec_a}_pad_{}", &sec_b[..50]);
        let scrubbed_compact = r.scrub_truncated_str(&compact);
        assert_eq!(scrubbed_compact, format!("0123456789{REDACTED}"));
        assert!(!scrubbed_compact.contains("sk_alpha"));
        assert!(!scrubbed_compact.contains("sk_beta"));

        // Case 2: safe prefix between `sec_a` and `unsafe_start` survives while sliced `sec_b`
        // inside the unsafe tail window is discarded.
        let padded = format!("0123456789{sec_a}{}x{}", "_pad_".repeat(30), &sec_b[..50]);
        let scrubbed_padded = r.scrub_truncated_str(&padded);
        assert!(scrubbed_padded.starts_with(&format!("0123456789{REDACTED}_pad_")));
        assert!(!scrubbed_padded.contains("sk_alpha"));
        assert!(!scrubbed_padded.contains("sk_beta"));
    }
}
