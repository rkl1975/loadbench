//! `loadbench validate --strict` hygiene lints (ADR-0016, issue #159).
//!
//! Strict lints run on an already **valid** spec and never change what `validate` accepts:
//! they return [`StrictWarning`]s that `loadbench validate --strict` prints to stderr (one per
//! line, each with a JSON pointer) and turns into exit code `3`.
//!
//! Rules (the frozen v1 list is documented in `docs/compatibility-v1.md`):
//!
//! - [`RULE_PLAINTEXT_URL`]: a target / base URL / endpoint uses plaintext `http://`, `ws://`
//!   or `grpc://` to a host that is not loopback. Checked fields: `/target`; every step's `target`, absolute
//!   `get`/`post`/`put`/`patch`/`delete`/`head` URL, `ws.path` and `sse.path` (in `setup`,
//!   `teardown`, `auth.step` and `scenarios[*].steps`); `sse.agentic_loop.tool_handlers.*`
//!   `http.url`, `grpc.target` and `mcp.url` (MCP endpoint); `auth.oauth2_client_credentials.
//!   token_url` and `auth.jwt_assertion.token_url`; `telemetry.otlp.endpoint` and
//!   `telemetry.prometheus_remote_write.endpoint` (collectors).
//! - [`RULE_PLAINTEXT_FEEDER`]: a remote feeder `path` or its `object_store.endpoint_url` uses
//!   plaintext `http://` to a non-loopback host.
//! - [`RULE_DEPRECATED_FIELD`]: a field listed in [`DEPRECATED_FIELDS`] is present. The v1.0
//!   list is empty (no legacy aliases exist); the plumbing is in place so a future 1.x minor can
//!   deprecate a field with a `--strict` warning at least one minor before its removal in 2.0.
//!
//! Loopback hosts are exempt: `127.0.0.0/8`, IPv4-mapped `::ffff:127.0.0.0/104`, `::1` and
//! `localhost` / `localhost.` (case-insensitive). A host that is still a `${ENV}` placeholder
//! (with `--allow-unresolved-env`) or a `{{template}}` expression is unknown and never warned
//! about; nor is a value whose scheme is itself a placeholder. A placeholder only in the
//! userinfo, port or path does not make the host unknown. A value without placeholders is parsed
//! like the runtime does (WHATWG URL rules, e.g. `\` ends the authority); a value with one is
//! split manually, also treating `\` as an authority terminator. Only the host is ever printed
//! (never userinfo, port, path or query; IDN hosts as punycode); a host that came wholly or
//! partly from a resolved `${ENV}` value — compared both as parsed and as written in the
//! resolved value — is printed as `<redacted>`. Control and Unicode format / bidi characters in
//! pointer segments are escaped.

use std::fmt;
use std::net::IpAddr;

use serde_json::Value;

use super::ValidatedSpec;

/// Rule id for plaintext `http://` / `ws://` / `grpc://` target, base URL, MCP and collector
/// endpoints.
pub const RULE_PLAINTEXT_URL: &str = "strict/plaintext-url";
/// Rule id for remote feeders fetched over plaintext `http://`.
pub const RULE_PLAINTEXT_FEEDER: &str = "strict/plaintext-feeder";
/// Rule id for deprecated spec fields (see [`DEPRECATED_FIELDS`]).
pub const RULE_DEPRECATED_FIELD: &str = "strict/deprecated-field";

/// A single `--strict` hygiene warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictWarning {
    /// Stable rule id (e.g. [`RULE_PLAINTEXT_URL`]).
    pub rule: &'static str,
    /// RFC 6901 JSON pointer of the offending field (e.g. `/scenarios/0/steps/1/get`).
    pub pointer: String,
    /// Human-readable explanation (never contains userinfo, paths, queries or env secrets).
    pub message: String,
}

impl fmt::Display for StrictWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "warning[{}]: {} {}",
            self.rule, self.pointer, self.message
        )
    }
}

/// A deprecated spec field: warned about under `--strict` for at least one 1.x minor release
/// before it may be removed in spec `version: "2"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeprecatedField {
    /// JSON pointer pattern; a `*` segment matches any array index or object key.
    pub pointer: &'static str,
    /// Release that deprecated the field (e.g. `"1.1"`).
    pub since: &'static str,
    /// What to use instead.
    pub replacement: &'static str,
}

/// Deprecated v1 spec fields. Empty in v1.0.0: no legacy `v0.x` aliases exist in `config/`.
pub const DEPRECATED_FIELDS: &[DeprecatedField] = &[];

/// Run every `--strict` lint over a validated spec.
///
/// Lints the `${ENV}`-resolved document, so hosts supplied through resolved environment
/// variables are checked too; a host that came from a resolved value is printed as
/// `<redacted>`. Only the interpolated host is ever redacted: the fixed message text (rule
/// wording, scheme) is never rewritten, even when an env value happens to equal it.
#[must_use]
pub fn lint_strict(validated: &ValidatedSpec) -> Vec<StrictWarning> {
    lint_document_inner(
        &validated.document.value,
        DEPRECATED_FIELDS,
        &validated.resolved_secrets,
    )
}

/// Run every `--strict` lint over a raw (schema-valid) spec document with an explicit
/// deprecation list. Exposed for tests and embedders; [`lint_strict`] is the CLI entry point.
#[must_use]
pub fn lint_document(document: &Value, deprecated: &[DeprecatedField]) -> Vec<StrictWarning> {
    lint_document_inner(document, deprecated, &[])
}

fn lint_document_inner(
    document: &Value,
    deprecated: &[DeprecatedField],
    resolved_env: &[String],
) -> Vec<StrictWarning> {
    let mut out = Vec::new();
    let mut lint = UrlLint {
        resolved_env,
        out: &mut out,
    };
    lint.plaintext_urls(document);
    lint_deprecated_fields(document, deprecated, &mut out);
    out
}

/// Escape a JSON object key for use as an RFC 6901 pointer segment. Control characters are
/// additionally escaped (e.g. a newline becomes `\n`), and so are Unicode format characters
/// (General Category `Cf`, e.g. bidi overrides `U+202E` and zero-width `U+200B`) and the line /
/// paragraph separators (`U+2028` / `U+2029`), so a crafted key cannot inject lines, terminal escape
/// sequences or visually reordered text into the printed warning.
fn escape_segment(key: &str) -> String {
    let mut escaped = String::with_capacity(key.len());
    for c in key.chars() {
        match c {
            '~' => escaped.push_str("~0"),
            '/' => escaped.push_str("~1"),
            c if c.is_control() => escaped.extend(c.escape_debug()),
            c if is_format_or_separator(c) => escaped.extend(c.escape_unicode()),
            c => escaped.push(c),
        }
    }
    escaped
}

/// `true` for Unicode General Category `Cf` (format: bidi controls, zero-width characters,
/// soft hyphen, BOM, tags, ...; Unicode 16.0) plus `U+2028` / `U+2029` (line / paragraph
/// separator, which some terminals render as a line break).
fn is_format_or_separator(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// `true` when a host came wholly or partly from a resolved `${ENV}` value. Each form of the
/// host is checked — the normalised host as printed (punycode, compressed IPv6, dotted-quad
/// IPv4) and the raw host as written in the resolved value (IDN, uncompressed IPv6, `10.1`,
/// percent-encoding) — so normalisation cannot hide where it came from. A form matches when
/// some resolved value contains it, or it contains a resolved value of at least 3 bytes (the
/// threshold `redact_resolved_values` uses). Case-insensitive.
fn host_from_resolved_env(forms: &[&str], resolved_env: &[String]) -> bool {
    let forms: Vec<String> = forms
        .iter()
        .map(|f| f.trim().to_lowercase())
        .filter(|f| !f.is_empty())
        .collect();
    resolved_env.iter().any(|value| {
        let value = value.trim().to_lowercase();
        !value.is_empty()
            && forms.iter().any(|form| {
                let bare = form.trim_start_matches('[').trim_end_matches(']');
                (!bare.is_empty() && value.contains(bare))
                    || (value.len() >= 3 && form.contains(value.as_str()))
            })
    })
}

struct UrlLint<'a> {
    resolved_env: &'a [String],
    out: &'a mut Vec<StrictWarning>,
}

impl UrlLint<'_> {
    fn plaintext_urls(&mut self, doc: &Value) {
        self.check_url(doc.get("target"), "/target", RULE_PLAINTEXT_URL);

        for (container, steps) in [
            ("/setup", doc.get("setup")),
            ("/teardown", doc.get("teardown")),
        ] {
            if let Some(steps) = steps.and_then(Value::as_array) {
                for (i, step) in steps.iter().enumerate() {
                    self.lint_step(step, &format!("{container}/{i}"));
                }
            }
        }

        if let Some(auth) = doc.get("auth") {
            if let Some(step) = auth.get("step") {
                self.lint_step(step, "/auth/step");
            }
            for block in ["oauth2_client_credentials", "jwt_assertion"] {
                self.check_url(
                    auth.get(block).and_then(|b| b.get("token_url")),
                    &format!("/auth/{block}/token_url"),
                    RULE_PLAINTEXT_URL,
                );
            }
        }

        if let Some(scenarios) = doc.get("scenarios").and_then(Value::as_array) {
            for (si, scenario) in scenarios.iter().enumerate() {
                if let Some(steps) = scenario.get("steps").and_then(Value::as_array) {
                    for (i, step) in steps.iter().enumerate() {
                        self.lint_step(step, &format!("/scenarios/{si}/steps/{i}"));
                    }
                }
            }
        }

        if let Some(telemetry) = doc.get("telemetry") {
            for collector in ["otlp", "prometheus_remote_write"] {
                self.check_url(
                    telemetry.get(collector).and_then(|c| c.get("endpoint")),
                    &format!("/telemetry/{collector}/endpoint"),
                    RULE_PLAINTEXT_URL,
                );
            }
        }

        if let Some(feeders) = doc.get("feeders").and_then(Value::as_object) {
            for (name, feeder) in feeders {
                let base = format!("/feeders/{}", escape_segment(name));
                self.check_url(
                    feeder.get("path"),
                    &format!("{base}/path"),
                    RULE_PLAINTEXT_FEEDER,
                );
                self.check_url(
                    feeder
                        .get("object_store")
                        .and_then(|o| o.get("endpoint_url")),
                    &format!("{base}/object_store/endpoint_url"),
                    RULE_PLAINTEXT_FEEDER,
                );
            }
        }
    }

    fn lint_step(&mut self, step: &Value, pointer: &str) {
        for field in ["target", "get", "post", "put", "patch", "delete", "head"] {
            self.check_url(
                step.get(field),
                &format!("{pointer}/{field}"),
                RULE_PLAINTEXT_URL,
            );
        }
        for proto in ["ws", "sse"] {
            self.check_url(
                step.get(proto).and_then(|p| p.get("path")),
                &format!("{pointer}/{proto}/path"),
                RULE_PLAINTEXT_URL,
            );
        }
        if let Some(handlers) = step
            .get("sse")
            .and_then(|s| s.get("agentic_loop"))
            .and_then(|a| a.get("tool_handlers"))
            .and_then(Value::as_object)
        {
            for (name, handler) in handlers {
                let base = format!(
                    "{pointer}/sse/agentic_loop/tool_handlers/{}",
                    escape_segment(name)
                );
                for (kind, field) in [("http", "url"), ("grpc", "target"), ("mcp", "url")] {
                    self.check_url(
                        handler.get(kind).and_then(|h| h.get(field)),
                        &format!("{base}/{kind}/{field}"),
                        RULE_PLAINTEXT_URL,
                    );
                }
            }
        }
    }

    fn check_url(&mut self, value: Option<&Value>, pointer: &str, rule: &'static str) {
        let Some(raw) = value.and_then(Value::as_str) else {
            return;
        };
        if let Some(found) = classify(raw) {
            let host = if host_from_resolved_env(&[&found.host, found.raw_host], self.resolved_env)
            {
                "<redacted>".to_string()
            } else {
                found.host
            };
            self.out.push(StrictWarning {
                rule,
                pointer: pointer.to_string(),
                message: format!(
                    "uses plaintext {}:// to non-loopback host {host}",
                    found.scheme
                ),
            });
        }
    }
}

/// Classify `raw`: `Some((scheme, host))` when it is an `http://` / `ws://` / `grpc://` URL
/// whose host is known and not loopback; `None` for TLS schemes, relative paths, non-URL
/// values, unparseable URLs, loopback hosts, and hosts that are unresolved `${ENV}` /
/// `{{template}}` placeholders. Placeholders only in the userinfo, port or path do not hide the
/// host. Never panics, for any input.
#[must_use]
pub fn plaintext_non_loopback_host(raw: &str) -> Option<(&'static str, String)> {
    classify(raw).map(|found| (found.scheme, found.host))
}

/// A plaintext, non-loopback URL found by [`classify`].
struct PlaintextHost<'a> {
    scheme: &'static str,
    /// Normalised host as printed (punycode domain, dotted-quad IPv4, `[compressed]` IPv6).
    host: String,
    /// The host exactly as written in `raw` (used only to decide redaction, never printed).
    raw_host: &'a str,
}

const PLAINTEXT_SCHEMES: [&str; 3] = ["http", "ws", "grpc"];

fn classify(raw: &str) -> Option<PlaintextHost<'_>> {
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
    if host_is_loopback(&host) {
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

fn host_is_loopback(host: &url::Host<String>) -> bool {
    match host {
        url::Host::Domain(name) => {
            let name = name.strip_suffix('.').unwrap_or(name);
            name.eq_ignore_ascii_case("localhost")
        }
        url::Host::Ipv4(ip) => IpAddr::V4(*ip).is_loopback(),
        url::Host::Ipv6(ip) => {
            IpAddr::V6(*ip).is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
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
fn host_part(host_port: &str) -> &str {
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

fn lint_deprecated_fields(
    doc: &Value,
    deprecated: &[DeprecatedField],
    out: &mut Vec<StrictWarning>,
) {
    for field in deprecated {
        let segments: Vec<&str> = field
            .pointer
            .strip_prefix('/')
            .unwrap_or(field.pointer)
            .split('/')
            .collect();
        let mut matches = Vec::new();
        collect_pointer_matches(doc, &segments, String::new(), &mut matches);
        for pointer in matches {
            out.push(StrictWarning {
                rule: RULE_DEPRECATED_FIELD,
                pointer,
                message: format!(
                    "is deprecated since {} and will be removed in spec version \"2\"; use {} instead",
                    field.since, field.replacement
                ),
            });
        }
    }
}

fn collect_pointer_matches(node: &Value, segments: &[&str], prefix: String, out: &mut Vec<String>) {
    let Some((head, tail)) = segments.split_first() else {
        out.push(prefix);
        return;
    };
    match node {
        Value::Object(map) => {
            for (key, child) in map {
                let escaped = escape_segment(key);
                if *head == "*" || *head == escaped {
                    collect_pointer_matches(child, tail, format!("{prefix}/{escaped}"), out);
                }
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                if *head == "*" || head.parse::<usize>() == Ok(i) {
                    collect_pointer_matches(child, tail, format!("{prefix}/{i}"), out);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EnvOptions, validate_str_with_env};
    use serde_json::json;
    use std::collections::HashMap;

    fn lint(doc: &Value) -> Vec<StrictWarning> {
        lint_document(doc, DEPRECATED_FIELDS)
    }

    fn pointers(warnings: &[StrictWarning]) -> Vec<&str> {
        warnings.iter().map(|w| w.pointer.as_str()).collect()
    }

    #[test]
    fn plaintext_classifier_flags_only_non_loopback_http_and_ws() {
        for (raw, scheme, host) in [
            ("http://example.com", "http", "example.com"),
            ("HTTP://Example.COM:8080/x?y=1", "http", "example.com"),
            ("ws://chat.example.com/socket", "ws", "chat.example.com"),
            ("http://user:pw@api.example.com/", "http", "api.example.com"),
            ("http://10.0.0.5:9000", "http", "10.0.0.5"),
            ("http://[2001:db8::1]:80/", "http", "[2001:db8::1]"),
            ("http://128.0.0.1", "http", "128.0.0.1"),
            (
                "http://localhost.example.com",
                "http",
                "localhost.example.com",
            ),
            (
                "http://api.example.com/${PATH_PART}",
                "http",
                "api.example.com",
            ),
            // D5: a placeholder only in userinfo / port does not hide a literal host.
            (
                "http://user:${PASS}@api.example.com/",
                "http",
                "api.example.com",
            ),
            (
                "http://api.example.com:${PORT}/x",
                "http",
                "api.example.com",
            ),
            (
                "http://${USER}:{{pw}}@api.example.com:{{port}}",
                "http",
                "api.example.com",
            ),
            // D5: plaintext gRPC is covered and reported as grpc://.
            ("grpc://grpc.example.com:50051", "grpc", "grpc.example.com"),
            ("GRPC://10.1.2.3:50051/pkg.Svc", "grpc", "10.1.2.3"),
            // Mapped / trailing-dot look-alikes that are NOT loopback.
            ("http://[::ffff:10.0.0.1]/", "http", "[::ffff:10.0.0.1]"),
            (
                "http://localhost.evil.example.",
                "http",
                "localhost.evil.example.",
            ),
            // WHATWG special-scheme parsing (what the runtime uses) skips extra slashes, so
            // this connects to `no-host`.
            ("http:///no-host", "http", "no-host"),
        ] {
            assert_eq!(
                plaintext_non_loopback_host(raw),
                Some((scheme, host.to_string())),
                "{raw}"
            );
        }
    }

    #[test]
    fn plaintext_classifier_exempts_loopback_tls_relative_and_placeholders() {
        for raw in [
            "http://127.0.0.1:8000",
            "http://127.0.0.5",
            "http://127.255.255.254/x",
            "http://[::1]:9000/mcp",
            "ws://[::1]",
            "http://localhost:3000",
            "http://LOCALHOST",
            "ws://localhost/socket",
            "https://example.com",
            "wss://example.com",
            "grpcs://example.com",
            "s3://bucket/key.csv",
            "gs://bucket/obj",
            "az://acct/container/blob",
            "/relative/path",
            "./users.csv",
            "${TARGET_URL}",
            "${SCHEME}://example.com",
            "http://${API_HOST}/v1",
            "http://${API_HOST}:8080",
            "http://{{host}}/v1",
            "http://user:${PASS}@${HOST}/",
            "http://${HOST}:${PORT}/",
            "http://api.{{tenant}}.example.com/",
            "grpc://${GRPC_HOST}:50051",
            "not a url",
            // D5 loopback additions: trailing-dot localhost, IPv4-mapped 127.0.0.0/8, grpc.
            "http://localhost.:8080/x",
            "ws://LOCALHOST./socket",
            "http://[::ffff:127.0.0.1]:8080",
            "http://[::ffff:7f12:3456]/",
            "grpc://127.0.0.1:50051",
            "grpc://[::1]:50051",
            "grpc://localhost:50051",
        ] {
            assert_eq!(plaintext_non_loopback_host(raw), None, "{raw}");
        }
    }

    #[test]
    fn plaintext_url_rule_covers_targets_steps_auth_telemetry_and_mcp() {
        let doc = json!({
            "version": "1",
            "kind": "http",
            "target": "http://api.example.com",
            "setup": [{"post": "http://setup.example.com/seed"}],
            "teardown": [{"delete": "/relative/cleanup"}, {"delete": "http://127.0.0.1/td"}],
            "auth": {
                "step": {"post": "ws://auth.example.com/login"},
                "oauth2_client_credentials": {"token_url": "http://idp.example.com/token"},
                "jwt_assertion": {"token_url": "https://idp.example.com/token"}
            },
            "telemetry": {
                "otlp": {"endpoint": "http://otel.example.com:4318"},
                "prometheus_remote_write": {"endpoint": "http://localhost:9090/api/v1/write"}
            },
            "scenarios": [{
                "name": "s",
                "steps": [
                    {"get": "/healthz"},
                    {"get": "http://other.example.com/x", "target": "http://base.example.com"},
                    {"ws": {"path": "ws://ws.example.com/chat"}},
                    {"sse": {
                        "path": "http://sse.example.com/events",
                        "agentic_loop": {
                            "max_turns": 2,
                            "max_context_tokens": 100,
                            "tool_handlers": {
                                "search": {"http": {"url": "http://tools.example.com/s"}},
                                "rpc/x": {"grpc": {"target": "http://grpc.example.com", "method": "a.B/C"}},
                                "mcp": {"mcp": {"url": "http://mcp.example.com/mcp"}},
                                "local": {"mcp": {"url": "http://127.0.0.1:9100/mcp"}},
                                "mock": {"mock": {"json": {}}}
                            }
                        }
                    }}
                ]
            }]
        });
        let warnings = lint(&doc);
        assert!(warnings.iter().all(|w| w.rule == RULE_PLAINTEXT_URL));
        assert_eq!(
            pointers(&warnings),
            vec![
                "/target",
                "/setup/0/post",
                "/auth/step/post",
                "/auth/oauth2_client_credentials/token_url",
                "/scenarios/0/steps/1/target",
                "/scenarios/0/steps/1/get",
                "/scenarios/0/steps/2/ws/path",
                "/scenarios/0/steps/3/sse/path",
                "/scenarios/0/steps/3/sse/agentic_loop/tool_handlers/mcp/mcp/url",
                "/scenarios/0/steps/3/sse/agentic_loop/tool_handlers/rpc~1x/grpc/target",
                "/scenarios/0/steps/3/sse/agentic_loop/tool_handlers/search/http/url",
                "/telemetry/otlp/endpoint",
            ]
        );
        assert_eq!(
            warnings[0].to_string(),
            "warning[strict/plaintext-url]: /target uses plaintext http:// to non-loopback host api.example.com"
        );
        assert!(warnings[2].message.contains("plaintext ws://"));
    }

    #[test]
    fn plaintext_url_rule_covers_grpc_tool_handlers_and_targets() {
        let doc = json!({
            "target": "grpc://grpc.example.com:50051",
            "scenarios": [{"name": "s", "steps": [
                {"sse": {"path": "/events", "agentic_loop": {"tool_handlers": {
                    "rpc": {"grpc": {"target": "grpc://tools.example.com:50051", "method": "a.B/C"}},
                    "tls": {"grpc": {"target": "grpcs://tools.example.com:50051", "method": "a.B/C"}}
                }}}}
            ]}]
        });
        let warnings = lint(&doc);
        assert_eq!(
            pointers(&warnings),
            vec![
                "/target",
                "/scenarios/0/steps/0/sse/agentic_loop/tool_handlers/rpc/grpc/target",
            ]
        );
        assert_eq!(
            warnings[0].to_string(),
            "warning[strict/plaintext-url]: /target uses plaintext grpc:// to non-loopback host grpc.example.com"
        );
    }

    #[test]
    fn pointer_segments_escape_control_characters() {
        let doc = json!({
            "feeders": {
                "a\nb": {"path": "http://x.example.com/a.csv"},
                "\u{1b}[31mred~/": {"path": "http://y.example.com/b.csv"}
            }
        });
        let warnings = lint(&doc);
        assert_eq!(
            pointers(&warnings),
            vec!["/feeders/\\u{1b}[31mred~0~1/path", "/feeders/a\\nb/path",]
        );
        for w in &warnings {
            let printed = w.to_string();
            assert!(!printed.chars().any(char::is_control), "{printed:?}");
        }
    }

    #[test]
    fn plaintext_feeder_rule_flags_remote_http_paths_and_endpoints_only() {
        let doc = json!({
            "target": "https://api.example.com",
            "feeders": {
                "local": {"path": "./users.csv"},
                "remote_http": {"path": "http://data.example.com/users.csv"},
                "remote_https": {"path": "https://data.example.com/users.csv"},
                "loop": {"path": "http://127.0.0.1:9000/users.csv"},
                "s3": {"path": "s3://bucket/users.csv"},
                "minio": {"path": "s3://bucket/u.csv", "object_store": {"endpoint_url": "http://minio.internal:9000"}},
                "minio_local": {"path": "s3://bucket/u.csv", "object_store": {"endpoint_url": "http://localhost:9000"}},
                "a/b": {"path": "http://x.example.com/a.csv"}
            }
        });
        let warnings = lint(&doc);
        assert!(warnings.iter().all(|w| w.rule == RULE_PLAINTEXT_FEEDER));
        assert_eq!(
            pointers(&warnings),
            vec![
                "/feeders/a~1b/path",
                "/feeders/minio/object_store/endpoint_url",
                "/feeders/remote_http/path",
            ]
        );
        assert_eq!(
            warnings[2].to_string(),
            "warning[strict/plaintext-feeder]: /feeders/remote_http/path uses plaintext http:// to non-loopback host data.example.com"
        );
    }

    #[test]
    fn secure_and_loopback_spec_has_no_warnings() {
        let doc = json!({
            "target": "https://api.example.com",
            "scenarios": [{"name": "s", "steps": [
                {"get": "/a"},
                {"get": "https://cdn.example.com/b"},
                {"ws": {"path": "wss://ws.example.com"}},
                {"target": "http://127.0.0.5:8080", "get": "/c"},
                {"target": "http://[::1]:8080", "get": "/d"},
                {"target": "http://LOCALHOST:8080", "get": "/e"}
            ]}],
            "telemetry": {"otlp": {"endpoint": "https://otel.example.com"}}
        });
        assert!(lint(&doc).is_empty());
    }

    #[test]
    fn deprecation_list_is_empty_in_v1_and_plumbing_reports_matches() {
        assert!(DEPRECATED_FIELDS.is_empty());
        let doc = json!({
            "target": "https://api.example.com",
            "scenarios": [
                {"name": "a", "legacy": 1, "steps": []},
                {"name": "b", "steps": []},
                {"name": "c", "legacy": 2, "steps": []}
            ],
            "feeders": {"x/y": {"path": "a.csv", "old": true}}
        });
        assert!(lint(&doc).is_empty());
        let rules = [
            DeprecatedField {
                pointer: "/scenarios/*/legacy",
                since: "1.1",
                replacement: "`modern`",
            },
            DeprecatedField {
                pointer: "/feeders/*/old",
                since: "1.2",
                replacement: "`new`",
            },
        ];
        let warnings = lint_document(&doc, &rules);
        assert!(warnings.iter().all(|w| w.rule == RULE_DEPRECATED_FIELD));
        assert_eq!(
            pointers(&warnings),
            vec![
                "/scenarios/0/legacy",
                "/scenarios/2/legacy",
                "/feeders/x~1y/old"
            ]
        );
        assert_eq!(
            warnings[0].to_string(),
            "warning[strict/deprecated-field]: /scenarios/0/legacy is deprecated since 1.1 and will be removed in spec version \"2\"; use `modern` instead"
        );
    }

    #[test]
    fn lint_strict_checks_resolved_env_hosts_and_skips_unresolved_ones() {
        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://${LB_STRICT_HOST}:8080\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"http://${LB_STRICT_UNSET_HOST}/x\"\n      - get: \"http://plain.example.com/${LB_STRICT_UNSET_PATH}\"\n";

        // Resolved: the target host came from the environment; it is still linted, but the
        // resolved value is redacted from the printed message.
        let env: HashMap<String, String> = HashMap::from([(
            "LB_STRICT_HOST".to_string(),
            "env-host.example.com".to_string(),
        )]);
        let validated = validate_str_with_env(
            yaml,
            &env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("valid spec");
        let warnings = lint_strict(&validated);
        assert_eq!(
            pointers(&warnings),
            vec!["/target", "/scenarios/0/steps/1/get"]
        );
        assert!(!warnings[0].message.contains("env-host"), "{}", warnings[0]);
        assert!(
            warnings[0].message.ends_with("host <redacted>"),
            "{}",
            warnings[0]
        );
        assert!(warnings[1].message.ends_with("plain.example.com"));

        // Unresolved host placeholder: host unknown, no warning for it.
        let validated = validate_str_with_env(
            yaml,
            &HashMap::<String, String>::new(),
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("valid spec with unresolved env");
        assert_eq!(
            pointers(&lint_strict(&validated)),
            vec!["/scenarios/0/steps/1/get"]
        );
    }

    fn lint_with_env(yaml: &str, vars: &[(&str, &str)]) -> Vec<StrictWarning> {
        let env: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let validated = validate_str_with_env(
            yaml,
            &env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("valid spec");
        lint_strict(&validated)
    }

    fn spec_with_steps(target: &str, gets: &[&str]) -> String {
        use std::fmt::Write as _;
        let mut yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"{target}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n"
        );
        for get in gets {
            writeln!(yaml, "      - get: \"{get}\"").expect("write to String");
        }
        yaml
    }

    #[test]
    fn lint_strict_redacts_hosts_from_whole_partial_and_mixed_case_env_values() {
        let yaml = spec_with_steps(
            "${LB_WHOLE_URL}",
            &[
                "http://${LB_SUBDOMAIN}.corp.example.com/x",
                "http://${LB_MIXED_HOST}/y",
                "http://visible.example.com/${LB_PATH}",
                "http://user:${LB_PASS}@literal.example.com:${LB_PORT}/z",
            ],
        );
        let warnings = lint_with_env(
            &yaml,
            &[
                ("LB_WHOLE_URL", "http://Whole-Url.Example.com:8080/api"),
                ("LB_SUBDOMAIN", "secret-tenant"),
                ("LB_MIXED_HOST", "Mixed-Case.Example.COM"),
                ("LB_PATH", "some/path"),
                ("LB_PASS", "dummy-not-a-password"),
                ("LB_PORT", "8443"),
            ],
        );
        assert_eq!(
            pointers(&warnings),
            vec![
                "/target",
                "/scenarios/0/steps/0/get",
                "/scenarios/0/steps/1/get",
                "/scenarios/0/steps/2/get",
                "/scenarios/0/steps/3/get",
            ]
        );
        for w in &warnings[..3] {
            assert!(w.message.ends_with("host <redacted>"), "{w}");
        }
        for w in &warnings {
            let lower = w.to_string().to_ascii_lowercase();
            for leaked in ["whole-url", "secret-tenant", "mixed-case", "dummy-not"] {
                assert!(!lower.contains(leaked), "{w}");
            }
        }
        assert!(warnings[3].message.ends_with("host visible.example.com"));
        assert!(warnings[4].message.ends_with("host literal.example.com"));
    }

    #[test]
    fn unresolved_userinfo_or_port_placeholder_still_warns_on_literal_host() {
        let yaml = spec_with_steps(
            "https://api.example.com",
            &[
                "http://user:${LB_UNSET_PASS}@plain.example.com/",
                "http://plain2.example.com:${LB_UNSET_PORT}/",
                "http://${LB_UNSET_HOST}:${LB_UNSET_PORT}/",
            ],
        );
        let warnings = lint_with_env(&yaml, &[]);
        assert_eq!(
            pointers(&warnings),
            vec!["/scenarios/0/steps/0/get", "/scenarios/0/steps/1/get"]
        );
        assert!(warnings[0].message.ends_with("host plain.example.com"));
        assert!(warnings[1].message.ends_with("host plain2.example.com"));
    }

    #[test]
    fn non_ascii_hosts_never_panic_and_warn_as_punycode() {
        for (raw, scheme, host) in [
            ("http://müller.de", "http", "xn--mller-kva.de"),
            ("http://müller.de/x", "http", "xn--mller-kva.de"),
            ("http://例え.jp:80", "http", "xn--r8jz45g.jp"),
            ("ws://bücher.example", "ws", "xn--bcher-kva.example"),
            // With a placeholder the authority is split manually (byte scan; must not panic).
            ("http://müller.de/${LB_PATH}", "http", "xn--mller-kva.de"),
            ("http://例え.jp:${LB_PORT}/x", "http", "xn--r8jz45g.jp"),
            (
                "ws://ü${LB_X}@bücher.example/",
                "ws",
                "xn--bcher-kva.example",
            ),
            ("grpc://{{user}}@例え.jp:50051", "grpc", "xn--r8jz45g.jp"),
        ] {
            assert_eq!(
                plaintext_non_loopback_host(raw),
                Some((scheme, host.to_string())),
                "{raw}"
            );
        }
        for raw in [
            "http://${LB_HOST}ü例:80",
            "http://ü${LB_HOST}",
            "http://例{{host}}.jp/",
            "http://ü${unterminated",
            "http://例{{unterminated:80",
            "http://[ü例",
            "ws://例:ü${X}",
        ] {
            assert_eq!(plaintext_non_loopback_host(raw), None, "{raw}");
        }
    }

    #[test]
    fn host_part_scans_bytes_inside_multibyte_hosts() {
        assert_eq!(host_part("müller.de:80"), "müller.de");
        assert_eq!(host_part("例え.jp"), "例え.jp");
        assert_eq!(host_part("ü${A}例:${P}"), "ü${A}例");
        assert_eq!(host_part("例{{a:b}}ü:1"), "例{{a:b}}ü");
        assert_eq!(host_part("ü${unterminated:1"), "ü${unterminated:1");
        assert_eq!(host_part("例{{x}:1"), "例{{x}:1");
        assert_eq!(host_part("[ü]:1"), "[ü]");
        assert_eq!(host_part("[例"), "[例");
        assert_eq!(host_part(""), "");
    }

    #[test]
    fn authority_follows_whatwg_backslash_and_userinfo_rules() {
        for (raw, scheme) in [
            // `\` ends the authority (special schemes): the runtime connects to evil.example.
            ("http://evil.example\\@127.0.0.1/", "http"),
            ("http://evil.example\\@127.0.0.1/${LB_PATH}", "http"),
            ("ws://evil.example\\@[::1]/", "ws"),
            ("http:\\\\evil.example\\x", "http"),
            ("http:/\\evil.example/${LB_PATH}", "http"),
            // WHATWG strips surrounding C0/space and tab/newline anywhere.
            (" http://ev\til.example/ ", "http"),
            ("ht\ntp://evil.example/${LB_PATH}", "http"),
        ] {
            assert_eq!(
                plaintext_non_loopback_host(raw),
                Some((scheme, "evil.example".to_string())),
                "{raw}"
            );
        }
        for raw in [
            // The authority is `user:pa` (invalid port): never report `user` as the host.
            "http://user:pa/ss@evil/",
            "http://user:pa/ss@evil/${LB_PATH}",
            "http://user:pa/ss@evil.example:${LB_PORT}/",
            // `\` ends the authority, so the host really is loopback.
            "http://127.0.0.1\\@evil.example/",
            "http://localhost\\@evil.example/${LB_PATH}",
        ] {
            let got = plaintext_non_loopback_host(raw);
            assert!(
                got.as_ref().is_none_or(|(_, h)| h != "user"),
                "{raw}: {got:?}"
            );
            assert_eq!(got, None, "{raw}");
        }
    }

    #[test]
    fn pointer_segments_escape_format_and_bidi_characters() {
        let doc = json!({
            "feeders": {
                "rtl\u{202e}gpj.exe": {"path": "http://x.example.com/a.csv"},
                "zero\u{200b}width\u{feff}": {"path": "http://y.example.com/b.csv"},
                "line\u{2028}sep\u{2029}": {"path": "http://z.example.com/c.csv"},
                "tag\u{e0041}\u{ad}": {"path": "http://w.example.com/d.csv"},
                "plain-ünïcödé-例": {"path": "http://v.example.com/e.csv"}
            }
        });
        let warnings = lint(&doc);
        assert_eq!(
            pointers(&warnings),
            vec![
                "/feeders/line\\u{2028}sep\\u{2029}/path",
                "/feeders/plain-ünïcödé-例/path",
                "/feeders/rtl\\u{202e}gpj.exe/path",
                "/feeders/tag\\u{e0041}\\u{ad}/path",
                "/feeders/zero\\u{200b}width\\u{feff}/path",
            ]
        );
        for w in &warnings {
            let printed = w.to_string();
            assert!(
                !printed
                    .chars()
                    .any(|c| c.is_control() || is_format_or_separator(c)),
                "{printed:?}"
            );
        }
    }

    #[test]
    fn lint_strict_redacts_normalised_hosts_by_their_raw_form() {
        let yaml = spec_with_steps(
            "https://api.example.com",
            &[
                "http://[${LB_V6}]:8080/a",
                "http://${LB_IDN}/b",
                "http://${LB_SHORT_V4}:9000/c",
                "http://${LB_PCT}/d",
                "${LB_SCHEME}://scheme-only.example.com/e",
            ],
        );
        let warnings = lint_with_env(
            &yaml,
            &[
                ("LB_V6", "2001:db8:0:0:0:0:0:7"),
                ("LB_IDN", "müller-geheim.example"),
                ("LB_SHORT_V4", "203.7"),
                ("LB_PCT", "%73ecret-pct.example"),
                ("LB_SCHEME", "http"),
            ],
        );
        assert_eq!(
            pointers(&warnings),
            vec![
                "/scenarios/0/steps/0/get",
                "/scenarios/0/steps/1/get",
                "/scenarios/0/steps/2/get",
                "/scenarios/0/steps/3/get",
                "/scenarios/0/steps/4/get",
            ]
        );
        for w in &warnings[..4] {
            assert!(w.message.ends_with("host <redacted>"), "{w}");
        }
        for w in &warnings {
            let lower = w.to_string().to_lowercase();
            for leaked in [
                "2001",
                "db8",
                "xn--",
                "geheim",
                "203.0.0.7",
                "secret-pct",
                "%73",
            ] {
                assert!(!lower.contains(leaked), "{w}");
            }
        }
        // The env value `http` only supplied the scheme: the fixed message text is intact and
        // the literal host is printed.
        assert_eq!(
            warnings[4].to_string(),
            "warning[strict/plaintext-url]: /scenarios/0/steps/4/get uses plaintext http:// to non-loopback host scheme-only.example.com"
        );
    }
}
