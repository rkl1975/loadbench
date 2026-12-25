//! AWS SigV4 canonical request, string-to-sign, and URI encoding helpers.

use http::{HeaderMap, HeaderName};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};

use super::signer::{ALGORITHM, SigV4Error};
use crate::util::crypto::sha256_hex;
use crate::util::text::percent_decode_lenient;

/// Headers never included in `SignedHeaders` (hop-by-hop, or routinely rewritten by
/// proxies / tracing after signing).
const UNSIGNED_HEADERS: &[&str] = &[
    "authorization",
    "user-agent",
    "x-amzn-trace-id",
    "expect",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Path canonicalisation options (exposed for the official test-vector harness).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalOptions {
    /// Remove empty / `.` segments and resolve `..` before encoding.
    pub normalize_path: bool,
    /// URI-encode the path as given (non-S3 "double" encoding). When `false` the path is
    /// percent-decoded first and encoded once (S3).
    pub double_encode_path: bool,
}

/// Build the canonical request and the `SignedHeaders` list.
///
/// `path` / `query` are the request-target components; see [`CanonicalOptions`].
///
/// # Errors
/// [`SigV4Error::InvalidHeaderValue`] for non-UTF-8 header values.
#[doc(hidden)]
pub fn canonical_request(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    payload_sha256_hex: &str,
    options: CanonicalOptions,
) -> Result<(String, String), SigV4Error> {
    let canonical_path = canonical_uri(path, options);
    let canonical_query = canonical_query(query.unwrap_or(""));

    let mut names: Vec<&str> = headers
        .keys()
        .map(HeaderName::as_str)
        .filter(|n| !UNSIGNED_HEADERS.contains(n))
        .collect();
    names.sort_unstable();
    names.dedup();

    let mut canonical_headers = String::new();
    for name in &names {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        for (i, value) in headers.get_all(*name).iter().enumerate() {
            if i > 0 {
                canonical_headers.push(',');
            }
            let value = value
                .to_str()
                .map_err(|_| SigV4Error::InvalidHeaderValue((*name).to_owned()))?;
            push_trimmed_collapsed(&mut canonical_headers, value);
        }
        canonical_headers.push('\n');
    }
    let signed_headers = names.join(";");
    let canonical = format!(
        "{method}\n{canonical_path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    Ok((canonical, signed_headers))
}

/// Build the SigV4 string to sign from `x-amz-date`, the credential scope and the
/// canonical request.
#[doc(hidden)]
#[must_use]
pub fn string_to_sign(amz_date: &str, scope: &str, canonical_request: &str) -> String {
    format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    )
}

fn push_trimmed_collapsed(out: &mut String, value: &str) {
    let mut first = true;
    for word in value.split([' ', '\t']).filter(|w| !w.is_empty()) {
        if !first {
            out.push(' ');
        }
        out.push_str(word);
        first = false;
    }
}

fn canonical_uri(path: &str, options: CanonicalOptions) -> String {
    let path = if path.is_empty() { "/" } else { path };
    let normalized;
    let path = if options.normalize_path {
        normalized = normalize_path(path);
        normalized.as_str()
    } else {
        path
    };
    if options.double_encode_path {
        uri_encode(path.as_bytes(), false)
    } else {
        uri_encode(&percent_decode_lenient(path), false)
    }
}

fn normalize_path(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = String::with_capacity(path.len());
    out.push('/');
    out.push_str(&segments.join("/"));
    if !segments.is_empty() && (path.ends_with('/') || path.ends_with("/.")) {
        out.push('/');
    }
    out
}

pub(super) fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (
                uri_encode(&percent_decode_lenient(k), true),
                uri_encode(&percent_decode_lenient(v), true),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

const AWS_UNRESERVED_ENCODE_SLASH: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

const AWS_UNRESERVED_KEEP_SLASH: &AsciiSet = &AWS_UNRESERVED_ENCODE_SLASH.remove(b'/');

/// AWS `UriEncode`: keep RFC 3986 unreserved bytes (and `/` unless `encode_slash`),
/// percent-encode everything else with uppercase hex.
#[doc(hidden)]
#[must_use]
pub fn uri_encode(input: &[u8], encode_slash: bool) -> String {
    let set = if encode_slash {
        AWS_UNRESERVED_ENCODE_SLASH
    } else {
        AWS_UNRESERVED_KEEP_SLASH
    };
    percent_encode(input, set).to_string()
}
