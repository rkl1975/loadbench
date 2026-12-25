//! Strict single-part HTTP `206 Content-Range` parsing and validation.

use http::HeaderMap;
use http::header::{CONTENT_RANGE, CONTENT_TYPE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SingleByteContentRange {
    pub(super) start: u64,
    pub(super) end_inclusive: u64,
    pub(super) complete_length: Option<u64>,
}

fn parse_decimal_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_single_byte_content_range(value: &str) -> Option<SingleByteContentRange> {
    let unit = value.get(..5)?;
    if !unit.eq_ignore_ascii_case("bytes") || value.as_bytes().get(5) != Some(&b' ') {
        return None;
    }
    let (range, complete_len_str) = value.get(6..)?.split_once('/')?;
    let (start_str, end_str) = range.split_once('-')?;
    let start = parse_decimal_u64(start_str)?;
    let end_inclusive = parse_decimal_u64(end_str)?;
    let complete_length = if complete_len_str == "*" {
        None
    } else {
        Some(parse_decimal_u64(complete_len_str)?)
    };
    if start > end_inclusive || complete_length.is_some_and(|complete| end_inclusive >= complete) {
        return None;
    }
    Some(SingleByteContentRange {
        start,
        end_inclusive,
        complete_length,
    })
}

fn complete_length_display(complete_length: Option<u64>) -> String {
    complete_length.map_or_else(|| "*".to_string(), |complete| complete.to_string())
}

/// Validate that a single-part `206` response is exactly the requested range, or the shorter
/// tail available at end-of-object. Multipart responses and non-EOF subsets fail closed because
/// this API cannot communicate a byte offset or multiple disconnected parts to callers.
pub(super) fn validate_single_part_content_range(
    headers: &HeaderMap,
    body_len: usize,
    requested_start: u64,
    requested_end_exclusive: u64,
) -> Result<SingleByteContentRange, String> {
    if headers.get_all(CONTENT_TYPE).iter().any(|value| {
        value.to_str().ok().is_some_and(|text| {
            text.split(';').next().is_some_and(|media_type| {
                media_type
                    .trim()
                    .eq_ignore_ascii_case("multipart/byteranges")
            })
        })
    }) {
        return Err("multipart/byteranges 206 response is unsupported".to_string());
    }

    let mut content_ranges = headers.get_all(CONTENT_RANGE).iter();
    let raw = content_ranges
        .next()
        .ok_or_else(|| "missing Content-Range header".to_string())?;
    if content_ranges.next().is_some() {
        return Err("multiple Content-Range headers".to_string());
    }
    let text = raw
        .to_str()
        .map_err(|_| "non-ASCII Content-Range header".to_string())?;
    let content_range = parse_single_byte_content_range(text)
        .ok_or_else(|| "malformed Content-Range header".to_string())?;

    let enclosed_len = (content_range.end_inclusive - content_range.start)
        .checked_add(1)
        .ok_or_else(|| "malformed Content-Range header".to_string())?;
    if enclosed_len != body_len as u64 {
        return Err(format!(
            "Content-Range bytes {}-{}/{} length {enclosed_len} does not match body length {body_len}",
            content_range.start,
            content_range.end_inclusive,
            complete_length_display(content_range.complete_length)
        ));
    }

    if requested_start >= requested_end_exclusive {
        return Err("invalid empty requested byte range".to_string());
    }
    let requested_end_inclusive = requested_end_exclusive - 1;
    if content_range.start != requested_start {
        return Err(format!(
            "Content-Range starts at byte {} instead of requested byte {requested_start}",
            content_range.start
        ));
    }
    if content_range.end_inclusive > requested_end_inclusive {
        return Err(format!(
            "Content-Range ends at byte {} past requested byte {requested_end_inclusive}",
            content_range.end_inclusive
        ));
    }
    let short_at_eof = content_range
        .complete_length
        .is_some_and(|complete| content_range.end_inclusive + 1 == complete);
    if content_range.end_inclusive < requested_end_inclusive && !short_at_eof {
        return Err(format!(
            "Content-Range bytes {}-{}/{} is a non-EOF subset of the requested range",
            content_range.start,
            content_range.end_inclusive,
            complete_length_display(content_range.complete_length)
        ));
    }
    Ok(content_range)
}
