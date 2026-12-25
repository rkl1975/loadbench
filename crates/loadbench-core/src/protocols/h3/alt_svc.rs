use http::HeaderMap;

/// Parsed `Alt-Svc` directive (RFC 7838) advertised by an HTTP origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltSvcEntry {
    /// Alternative protocol identifier (e.g. `"h3"`, `"h3-29"`, `"h2"`).
    pub protocol: String,
    /// Raw authority string (e.g. `":443"`, `"quic.example.com:8443"`).
    pub authority: String,
    /// Optional host override when the authority specifies a host before `:port`.
    pub host: Option<String>,
    /// Parsed port number, if present and valid.
    pub port: Option<u16>,
    /// `ma` (max-age) parameter in seconds, if present.
    pub max_age_secs: Option<u64>,
    /// Whether `persist=1` was specified.
    pub persist: bool,
}

impl AltSvcEntry {
    /// Returns `true` if this entry advertises HTTP/3 (`"h3"` or draft `"h3-*"`).
    #[must_use]
    pub fn is_h3(&self) -> bool {
        self.protocol == "h3" || self.protocol.starts_with("h3-")
    }
}

/// Parse an `Alt-Svc` header value into structured [`AltSvcEntry`] directives.
///
/// Supports `clear`, comma-separated entries (e.g. `h3=":443"; ma=86400, h3-29=":443"; ma=3600`),
/// and optional `ma` / `persist` parameters.
#[must_use]
pub fn parse_alt_svc(header_value: &str) -> Vec<AltSvcEntry> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("clear") {
        return Vec::new();
    }

    split_alt_svc_entries(trimmed)
        .into_iter()
        .filter_map(parse_single_alt_svc_entry)
        .collect()
}

/// Parse all `alt-svc` headers from an HTTP [`HeaderMap`].
#[must_use]
pub fn parse_alt_svc_headers(headers: &HeaderMap) -> Vec<AltSvcEntry> {
    headers
        .get_all(http::header::ALT_SVC)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(parse_alt_svc)
        .collect()
}

/// Returns `true` if any [`AltSvcEntry`] advertises HTTP/3 (`h3` or `h3-*`).
#[must_use]
pub fn supports_h3_alt_svc(entries: &[AltSvcEntry]) -> bool {
    entries.iter().any(AltSvcEntry::is_h3)
}

fn split_alt_svc_entries(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                let slice = input[start..idx].trim();
                if !slice.is_empty() {
                    parts.push(slice);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_single_alt_svc_entry(entry: &str) -> Option<AltSvcEntry> {
    let mut segments = entry.split(';').map(str::trim);
    let proto_auth = segments.next()?;
    let (proto_raw, auth_raw) = proto_auth.split_once('=')?;
    let protocol = proto_raw.trim();
    if protocol.is_empty() {
        return None;
    }

    let authority = auth_raw.trim().trim_matches('"').to_owned();
    if authority.is_empty() {
        return None;
    }

    let (host, port) = parse_alt_authority(&authority);
    let mut max_age_secs = None;
    let mut persist = false;

    for param in segments {
        if param.is_empty() {
            continue;
        }
        if let Some((k, v)) = param.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key.eq_ignore_ascii_case("ma") {
                max_age_secs = val.parse::<u64>().ok();
            } else if key.eq_ignore_ascii_case("persist") {
                persist = val == "1";
            }
        }
    }

    Some(AltSvcEntry {
        protocol: protocol.to_owned(),
        authority,
        host,
        port,
        max_age_secs,
        persist,
    })
}

fn parse_alt_authority(authority: &str) -> (Option<String>, Option<u16>) {
    if let Some(port_str) = authority.strip_prefix(':') {
        return (None, port_str.parse::<u16>().ok());
    }
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return (Some(ipv6.to_owned()), port);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let host_opt = (!host.is_empty()).then(|| host.to_owned());
        return (host_opt, port_str.parse::<u16>().ok());
    }
    (Some(authority.to_owned()), None)
}
