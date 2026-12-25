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

mod deprecated;
mod plaintext;
mod url_lint;

pub use deprecated::{DEPRECATED_FIELDS, DeprecatedField, RULE_DEPRECATED_FIELD};
pub use plaintext::{RULE_PLAINTEXT_FEEDER, RULE_PLAINTEXT_URL, plaintext_non_loopback_host};
pub use url_lint::{StrictWarning, lint_document, lint_strict};

#[cfg(test)]
use plaintext::host_part;
#[cfg(test)]
use serde_json::Value;
#[cfg(test)]
use url_lint::is_format_or_separator;

#[cfg(test)]
#[path = "strict_tests.rs"]
mod tests;
