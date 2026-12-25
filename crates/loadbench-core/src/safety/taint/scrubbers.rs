//! Text, URL, HTTP header, and JSON redaction passes.

use http::{HeaderMap, HeaderValue};
use serde_json::Value;

use super::classify::{
    REDACTED, is_sensitive_field_name, is_sensitive_header_name, is_sensitive_query_param,
};

pub(super) fn scrub_text_with_variants(
    input: &str,
    global: &[String],
    ephemeral: &[String],
) -> String {
    let mut out = apply_variants(input, global, ephemeral);
    out = scrub_url_userinfo_in_text(&out);
    out = scrub_query_params_in_text(&out);
    out = scrub_inline_headers_in_text(&out);
    out
}

pub(super) fn scrub_truncated_text_with_variants(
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

pub(super) fn scrub_headers_with_variants(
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

pub(super) fn scrub_http_headers_with_variants(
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
pub(super) fn scrub_auth_json(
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

pub(super) fn scrub_json_with_variants(
    value: &Value,
    global: &[String],
    ephemeral: &[String],
) -> Value {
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
