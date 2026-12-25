//! Plaintext URL classification and placeholder-aware authority/host parsing.

use crate::util::net::{LoopbackOptions, is_loopback_host};

/// Rule id for plaintext `http://` / `ws://` / `grpc://` target, base URL, MCP and collector
/// endpoints.
pub const RULE_PLAINTEXT_URL: &str = "strict/plaintext-url";
/// Rule id for remote feeders fetched over plaintext `http://`.
pub const RULE_PLAINTEXT_FEEDER: &str = "strict/plaintext-feeder";

/// Classify `raw`: `Some((scheme, host))` when it is an `http://` / `ws://` / `grpc://` URL
/// whose host is known and not loopback; `None` for TLS schemes, relative paths, non-URL
/// values, unparseable URLs, loopback hosts, and hosts that are unresolved `${ENV}` /
/// `{{template}}` placeholders. Placeholders only in the userinfo, port or path do not hide the
/// host. Never panics, for any input.
#[must_use]
// allow-public-api: used by fuzz_yaml_spec and proptest_invariants
pub fn plaintext_non_loopback_host(raw: &str) -> Option<(&'static str, String)> {
    classify(raw).map(|found| (found.scheme, found.host))
}

/// A plaintext, non-loopback URL found by [`classify`].
pub(super) struct PlaintextHost<'a> {
    pub(super) scheme: &'static str,
    /// Normalised host as printed (punycode domain, dotted-quad IPv4, `[compressed]` IPv6).
    pub(super) host: String,
    /// The host exactly as written in `raw` (used only to decide redaction, never printed).
    pub(super) raw_host: &'a str,
}

const PLAINTEXT_SCHEMES: [&str; 3] = ["http", "ws", "grpc"];

pub(super) fn classify(raw: &str) -> Option<PlaintextHost<'_>> {
    // WHATWG URL parsing strips leading/trailing C0 controls and spaces, and removes ASCII
    // tab / newline anywhere; mirror that so `" ht\ttp://h"` is classified like the runtime
    // parses it.
    let trimmed = raw.trim_matches(|c: char| c <= ' ');
    let has_tab_or_newline = trimmed.contains(['\t', '\n', '\r']);
    let cleaned: std::borrow::Cow<'_, str> = if has_tab_or_newline {
        trimmed.replace(['\t', '\n', '\r'], "").into()
    } else {
        trimmed.into()
    };
    let (scheme_part, after_colon) = cleaned.split_once(':')?;
    let scheme = PLAINTEXT_SCHEMES
        .into_iter()
        .find(|s| scheme_part.eq_ignore_ascii_case(s))?;

    let host = if cleaned.contains("${") || cleaned.contains("{{") {
        // A placeholder is present: split the authority manually so a placeholder outside the
        // host (userinfo / port / path) cannot hide a literal host, and one inside it can.
        let host_raw = manual_host(after_colon)?;
        if host_raw.contains("${") || host_raw.contains("{{") {
            return None;
        }
        parse_host(host_raw)?
    } else {
        // No placeholder: parse the whole URL like the runtime does. `grpc` is dialled as
        // cleartext HTTP/2, so every plaintext scheme is parsed with special-scheme (`http`)
        // rules: `\` ends the authority, userinfo ends at the last `@`, the port must be numeric.
        let parsed = url::Url::parse(&format!("http:{after_colon}")).ok()?;
        parsed.host()?.to_owned()
    };
    if is_loopback_host(
        &host,
        LoopbackOptions {
            allow_localhost_subdomains: false,
            allow_trailing_dot: true,
            allow_ipv4_mapped: true,
        },
    ) {
        return None;
    }
    let printed = match host {
        url::Host::Domain(name) => name,
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => format!("[{ip}]"),
    };
    if printed.is_empty() {
        return None;
    }
    // The raw host as written in `raw` (bytes, not normalised) for the redaction check. When
    // tabs/newlines were removed the slice cannot borrow from `raw`; fall back to the whole value.
    let raw_host = if has_tab_or_newline {
        trimmed
    } else {
        trimmed
            .split_once(':')
            .and_then(|(_, rest)| raw_authority_host(rest))
            .unwrap_or(trimmed)
    };
    Some(PlaintextHost {
        scheme,
        host: printed,
        raw_host,
    })
}

/// Parse a literal host (no placeholders) with WHATWG host rules.
fn parse_host(host_raw: &str) -> Option<url::Host<String>> {
    if host_raw.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(&format!("http://{host_raw}/")).ok()?;
    parsed.host().map(|h| h.to_owned())
}

/// The authority of the text after `scheme:` — leading `/` / `\` are skipped, and the
/// authority ends at the first `/`, `\`, `?` or `#` (special-scheme rules).
fn authority(after_colon: &str) -> &str {
    let rest = after_colon.trim_start_matches(['/', '\\']);
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

/// The raw host of the text after `scheme:` as written (userinfo and port removed). Used only
/// to decide redaction; `None` when there is no host.
fn raw_authority_host(after_colon: &str) -> Option<&str> {
    let authority = authority(after_colon);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = host_part(host_port);
    (!host.is_empty()).then_some(host)
}

/// Manual host extraction for values that contain a placeholder. Requires `//` (either slash
/// may be `\`), strips the userinfo (up to the last `@`), and returns `None` when the port is
/// neither numeric nor a placeholder (WHATWG would reject the URL, e.g. `http://user:pa/ss@h/` has the port `pa`).
fn manual_host(after_colon: &str) -> Option<&str> {
    let mut leading = after_colon.bytes();
    if !(matches!(leading.next(), Some(b'/' | b'\\'))
        && matches!(leading.next(), Some(b'/' | b'\\')))
    {
        return None;
    }
    let authority = authority(after_colon);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = host_part(host_port);
    let port = &host_port[host.len()..];
    if !(port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(port_is_numeric_or_placeholder))
    {
        return None;
    }
    (!host.is_empty()).then_some(host)
}

/// `true` when `port` (without the leading `:`) consists only of ASCII digits and complete
/// `${…}` / `{{…}}` placeholders.
fn port_is_numeric_or_placeholder(port: &str) -> bool {
    let bytes = port.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = placeholder_len(&bytes[i..]) {
            i += len;
        } else if bytes[i].is_ascii_digit() {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Length in bytes of a complete `${…}` / `{{…}}` placeholder at the start of `bytes`.
fn placeholder_len(bytes: &[u8]) -> Option<usize> {
    if bytes.starts_with(b"${") {
        bytes.iter().position(|&b| b == b'}').map(|end| end + 1)
    } else if bytes.starts_with(b"{{") {
        bytes.windows(2).position(|w| w == b"}}").map(|end| end + 2)
    } else {
        None
    }
}

/// The host of a `host[:port]` authority (userinfo already stripped). A bracketed IPv6
/// literal keeps its brackets; otherwise the host ends at the first `:` outside a `${…}` /
/// `{{…}}` placeholder. An unterminated placeholder makes the whole input the host.
///
/// Scans bytes, never slicing inside a multibyte character: every delimiter it looks for is
/// ASCII, so each index it slices at is a `char` boundary (IDN hosts such as `müller.de` or
/// `例え.jp` must not panic).
pub(super) fn host_part(host_port: &str) -> &str {
    let bytes = host_port.as_bytes();
    if bytes.first() == Some(&b'[') {
        return bytes
            .iter()
            .position(|&b| b == b']')
            .map_or(host_port, |end| &host_port[..=end]);
    }
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"${") || rest.starts_with(b"{{") {
            match placeholder_len(rest) {
                Some(len) => i += len,
                None => return host_port,
            }
        } else if bytes[i] == b':' {
            return &host_port[..i];
        } else {
            i += 1;
        }
    }
    host_port
}
