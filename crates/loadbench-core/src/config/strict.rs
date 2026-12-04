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
//! userinfo, port or path does not make the host unknown. Only the host is ever printed (never
//! userinfo, port, path or query); a host that came wholly or partly from a resolved `${ENV}`
//! value is printed as `<redacted>`. Control characters in pointer segments are escaped.

use std::fmt;
use std::net::IpAddr;

use serde_json::Value;

use super::ValidatedSpec;
use super::env::redact_resolved_values;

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
/// variables are checked too; any resolved value is redacted from the printed host.
#[must_use]
pub fn lint_strict(validated: &ValidatedSpec) -> Vec<StrictWarning> {
    let mut warnings = lint_document_inner(
        &validated.document.value,
        DEPRECATED_FIELDS,
        &validated.resolved_secrets,
    );
    // Defense in depth: also scrub any resolved value that still appears verbatim.
    if !validated.resolved_secrets.is_empty() {
        for w in &mut warnings {
            w.message = redact_resolved_values(&w.message, &validated.resolved_secrets);
        }
    }
    warnings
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
/// additionally escaped (e.g. a newline becomes `\n`) so a crafted key cannot inject lines or
/// terminal escape sequences into the printed warning.
fn escape_segment(key: &str) -> String {
    let mut escaped = String::with_capacity(key.len());
    for c in key.chars() {
        match c {
            '~' => escaped.push_str("~0"),
            '/' => escaped.push_str("~1"),
            c if c.is_control() => escaped.extend(c.escape_debug()),
            c => escaped.push(c),
        }
    }
    escaped
}

/// `true` when `host` (as printed) came wholly or partly from a resolved `${ENV}` value:
/// some resolved value contains the host, or the host contains a resolved value (of at least
/// 3 bytes, like [`redact_resolved_values`]). Case-insensitive.
fn host_from_resolved_env(host: &str, resolved_env: &[String]) -> bool {
    let host = host.to_ascii_lowercase();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    resolved_env.iter().any(|value| {
        let value = value.trim().to_ascii_lowercase();
        !value.is_empty()
            && (value.contains(bare) || (value.len() >= 3 && host.contains(value.as_str())))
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
        if let Some((scheme, host)) = plaintext_non_loopback_host(raw) {
            let host = if host_from_resolved_env(&host, self.resolved_env) {
                "<redacted>".to_string()
            } else {
                host
            };
            self.out.push(StrictWarning {
                rule,
                pointer: pointer.to_string(),
                message: format!("uses plaintext {scheme}:// to non-loopback host {host}"),
            });
        }
    }
}

/// Classify `raw`: `Some((scheme, host))` when it is an `http://` / `ws://` / `grpc://` URL
/// whose host is known and not loopback; `None` for TLS schemes, relative paths, non-URL
/// values, loopback hosts, and hosts that are unresolved `${ENV}` / `{{template}}`
/// placeholders. Placeholders only in the userinfo, port or path do not hide the host.
#[must_use]
pub fn plaintext_non_loopback_host(raw: &str) -> Option<(&'static str, String)> {
    let trimmed = raw.trim();
    let (scheme_part, rest) = trimmed.split_once("://")?;
    let scheme = ["http", "ws", "grpc"]
        .into_iter()
        .find(|s| scheme_part.eq_ignore_ascii_case(s))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // Userinfo ends at the last `@`; only the host decides whether the URL is "unknown".
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host_raw = host_part(host_port);
    if host_raw.is_empty() || host_raw.contains("${") || host_raw.contains("{{") {
        return None;
    }
    let parsed = url::Url::parse(&format!("http://{host_raw}/")).ok()?;
    let host = parsed.host()?;
    let loopback = match &host {
        url::Host::Domain(name) => {
            let name = name.strip_suffix('.').unwrap_or(name);
            name.eq_ignore_ascii_case("localhost")
        }
        url::Host::Ipv4(ip) => IpAddr::V4(*ip).is_loopback(),
        url::Host::Ipv6(ip) => {
            IpAddr::V6(*ip).is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    };
    if loopback {
        return None;
    }
    let host = match host {
        url::Host::Domain(name) => name.to_string(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => format!("[{ip}]"),
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host))
}

/// The host of a `host[:port]` authority (userinfo already stripped). A bracketed IPv6
/// literal keeps its brackets; otherwise the host ends at the first `:` outside a `${…}` /
/// `{{…}}` placeholder.
fn host_part(host_port: &str) -> &str {
    if host_port.starts_with('[') {
        return host_port
            .find(']')
            .map_or(host_port, |end| &host_port[..=end]);
    }
    let bytes = host_port.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if host_port[i..].starts_with("${") {
            match host_port[i..].find('}') {
                Some(end) => i += end + 1,
                None => return host_port,
            }
        } else if host_port[i..].starts_with("{{") {
            match host_port[i..].find("}}") {
                Some(end) => i += end + 2,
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
            "http:///no-host",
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
}
