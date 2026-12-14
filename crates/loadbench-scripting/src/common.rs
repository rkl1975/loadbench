//! Feature-neutral hook types and pure helpers shared by the Rhai (`scripting`)
//! and WASM (`wasm-hooks`) hook runtimes.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ring::{digest, hmac};

/// Default maximum number of hook operations (Rhai operations or WASM fuel units) per invocation.
pub const DEFAULT_MAX_OPERATIONS: u64 = 10_000;

/// Dynamic branching directive produced by a `before_request` or `after_response` hook.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BranchAction {
    /// Proceed normally with the current step.
    #[default]
    Continue,
    /// Skip the current step (in `before_request`) or remaining steps as configured.
    SkipStep,
    /// Jump to a named step within the current scenario.
    JumpToStep(String),
    /// Abort the current VU iteration with a reason.
    AbortIteration(String),
}

/// Mutable HTTP request context passed into `before_request` hooks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub vars: BTreeMap<String, String>,
}

/// HTTP response context passed into `after_response` hooks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub vars: BTreeMap<String, String>,
}

/// Return the current Unix epoch timestamp in milliseconds.
pub fn unix_timestamp_ms() -> i64 {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(ms).unwrap_or(i64::MAX)
}

/// Compute lowercase hexadecimal HMAC-SHA256(`secret`, `message`).
pub fn hmac_sha256_hex(secret: &str, message: &str) -> String {
    hmac_sha256_hex_bytes(secret.as_bytes(), message.as_bytes())
}

/// Compute lowercase hexadecimal HMAC-SHA256 over raw byte inputs.
#[must_use]
pub fn hmac_sha256_hex_bytes(secret: &[u8], message: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, message);
    bytes_to_lower_hex(tag.as_ref())
}

/// Compute standard Base64 HMAC-SHA256(`secret`, `message`).
pub fn hmac_sha256_base64(secret: &str, message: &str) -> String {
    hmac_sha256_base64_bytes(secret.as_bytes(), message.as_bytes())
}

/// Compute standard Base64 HMAC-SHA256 over raw byte inputs.
#[must_use]
pub fn hmac_sha256_base64_bytes(secret: &[u8], message: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, message);
    BASE64_STANDARD.encode(tag.as_ref())
}

/// Compute lowercase hexadecimal SHA-256(`input`).
pub fn sha256_hex(input: &str) -> String {
    sha256_hex_bytes(input.as_bytes())
}

/// Compute lowercase hexadecimal SHA-256 over raw bytes.
#[must_use]
pub fn sha256_hex_bytes(input: &[u8]) -> String {
    let sum = digest::digest(&digest::SHA256, input);
    bytes_to_lower_hex(sum.as_ref())
}

/// Encode `input` as standard Base64.
pub fn base64_encode(input: &str) -> String {
    base64_encode_bytes(input.as_bytes())
}

/// Encode raw bytes as standard Base64.
#[must_use]
pub fn base64_encode_bytes(input: &[u8]) -> String {
    BASE64_STANDARD.encode(input)
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
