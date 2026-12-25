//! UTF-8 truncation, lenient percent-decoding, and RFC 6901 JSON Pointer escaping.

/// Return the longest UTF-8-valid prefix of `s` that is at most `max_bytes` long.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    &s[..s.floor_char_boundary(max_bytes)]
}

/// Truncate `s` in place to at most `max_bytes` on a UTF-8 character boundary.
///
/// Returns `true` when any bytes were removed.
// allow-public-api: consumed by #478-#480 migrations
pub fn truncate_string_in_place(s: &mut String, max_bytes: usize) -> bool {
    if s.len() <= max_bytes {
        return false;
    }
    let cut = s.floor_char_boundary(max_bytes);
    s.truncate(cut);
    true
}

/// Truncate `s` on a UTF-8 character boundary and append `"..."` when shortened.
///
/// When `ellipsis_inside_budget` is `true`, the returned string never exceeds `max_bytes`; for
/// `max_bytes <= 3`, `"..."` is omitted and the prefix is truncated to `max_bytes` directly.
/// When `ellipsis_inside_budget` is `false`, up to `max_bytes` of prefix is kept and `"..."` is
/// appended after it.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn truncate_utf8_with_ellipsis(
    s: &str,
    max_bytes: usize,
    ellipsis_inside_budget: bool,
) -> String {
    if max_bytes == 0 || s.is_empty() {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if ellipsis_inside_budget {
        if max_bytes <= 3 {
            return truncate_utf8(s, max_bytes).to_string();
        }
        let prefix = truncate_utf8(s, max_bytes - 3);
        let mut out = String::with_capacity(prefix.len() + 3);
        out.push_str(prefix);
        out.push_str("...");
        out
    } else {
        let prefix = truncate_utf8(s, max_bytes);
        let mut out = String::with_capacity(prefix.len() + 3);
        out.push_str(prefix);
        out.push_str("...");
        out
    }
}

/// Leniently percent-decode `%XX` sequences into raw bytes.
///
/// Leaves `+` literal and preserves malformed sequences (such as `%zz` or trailing `%2`) verbatim.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn percent_decode_lenient(input: &str) -> Vec<u8> {
    percent_encoding::percent_decode_str(input).collect()
}

/// Escape a single RFC 6901 JSON Pointer reference token (`~` -> `~0`, `/` -> `~1`).
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn escape_json_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
#[path = "text_tests.rs"]
mod tests;
