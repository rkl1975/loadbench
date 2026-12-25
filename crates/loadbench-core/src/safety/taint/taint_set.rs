//! Zeroizing taint set and secret encoding variant expansion.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use super::classify::{MIN_TAINT_LEN, REDACTED};

#[derive(Default, Clone)]
pub(super) struct TaintSet {
    /// Variants sorted by descending byte length (then lexicographically) so longest matches win.
    pub(super) variants: Vec<String>,
    pub(super) seen: BTreeSet<String>,
}

impl TaintSet {
    /// Overwrite every stored secret variant in place before releasing it (ADR-0015).
    pub(super) fn wipe(&mut self) {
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
    pub(super) fn insert(&mut self, raw: &str) -> bool {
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

    pub(super) fn contains_raw(&self, raw: &str) -> bool {
        self.seen.contains(raw)
    }

    pub(super) fn variants(&self) -> &[String] {
        &self.variants
    }

    pub(super) fn clear(&mut self) {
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
