//! Ephemeral secret tainting for step headers/extracts and redact-before-truncate
//! helpers for `--smoke` snippets.

use serde_json::Value;

use crate::engine::lifecycle::{CompiledExtractor, LifecycleError, extract_from_response_partial};
use crate::safety::{EphemeralTaintGuard, is_sensitive_field_name, is_sensitive_header_name};
use crate::util::text::truncate_utf8;

use super::runtime::RunnerRuntime;

pub(super) fn taint_step_request_headers(
    rt: &RunnerRuntime,
    headers: &[(String, String)],
    taint_guard: &mut EphemeralTaintGuard<'_>,
) {
    for (k, v) in headers {
        if (is_sensitive_header_name(k) || is_sensitive_field_name(k))
            && !rt.redactor.is_globally_tainted(v.trim())
        {
            taint_guard.taint_header_secret(k, v);
        }
    }
}

pub(super) fn taint_and_apply_extracts(
    taint_guard: &mut EphemeralTaintGuard<'_>,
    ctx: &mut crate::feeders::template::TemplateContext,
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Option<LifecycleError> {
    let (extracted, extract_err) =
        extract_from_response_partial(step_label, extracts, json_body, headers);
    for (name, val, is_secret) in &extracted {
        taint_guard.taint_extract(name, val, *is_secret);
        if *is_secret || is_sensitive_field_name(name) {
            taint_guard.add_ephemeral_header_secret(val);
        }
    }
    if extract_err.is_none() {
        for (name, val, _) in extracted {
            ctx.insert(name, val);
        }
    }
    extract_err
}

/// Taint secret extract values without binding them, for paths that may record an error before
/// extraction runs.
pub(super) fn taint_secret_extracts(
    taint_guard: &mut EphemeralTaintGuard<'_>,
    extracts: &[CompiledExtractor],
    headers: &[(String, String)],
    json_body: Option<&Value>,
) {
    if !extracts.iter().any(|e| e.secret) {
        return;
    }
    let (extracted, _) = extract_from_response_partial("", extracts, json_body, headers);
    for (_, value, is_secret) in &extracted {
        if *is_secret {
            taint_guard.add_ephemeral_header_secret(value);
        }
    }
}

/// Scrubs the full smoke snippet before truncating so secrets spanning the
/// display cap cannot leak an unredacted prefix.
pub(super) fn scrub_and_truncate_smoke_str(
    guard: &EphemeralTaintGuard,
    input: &str,
    max_bytes: usize,
) -> String {
    let scrubbed = guard.scrub_str(input);
    truncate_utf8(&scrubbed, max_bytes).to_owned()
}

/// Converts raw smoke response bytes to UTF-8, scrubs secrets before
/// truncating, and returns `None` for empty bodies.
pub(super) fn scrub_and_truncate_smoke_bytes(
    guard: &EphemeralTaintGuard,
    bytes: &[u8],
    max_bytes: usize,
) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let raw = String::from_utf8_lossy(bytes);
    Some(scrub_and_truncate_smoke_str(guard, &raw, max_bytes))
}
