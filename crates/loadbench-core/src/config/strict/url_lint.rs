//! Strict lint entry points, warning type, escaping, and URL traversal.

use std::fmt;

use serde_json::Value;

use super::super::ValidatedSpec;
use super::deprecated::{DEPRECATED_FIELDS, DeprecatedField, lint_deprecated_fields};
use super::plaintext::{RULE_PLAINTEXT_FEEDER, RULE_PLAINTEXT_URL, classify};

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
// allow-public-api: library API used by proptest_invariants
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
pub(super) fn escape_segment(key: &str) -> String {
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
pub(super) fn is_format_or_separator(c: char) -> bool {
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
