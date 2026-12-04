//! Pure-Rust (`ring`) AWS Signature Version 4 request signing plus pure credential parsers.
//!
//! # Signing API
//!
//! [`SigV4Signer::sign`] signs a request **in place**: it takes the method, the request
//! [`Uri`] (wire form, i.e. already percent-encoded), the mutable [`HeaderMap`], the
//! lowercase hex SHA-256 of the payload (see [`sha256_hex`], [`EMPTY_PAYLOAD_SHA256`],
//! [`UNSIGNED_PAYLOAD`]), the credentials, and the signing time. It must run *after*
//! every other header mutation (hooks, `Host` insertion), because every header present
//! at signing time (minus a small hop-by-hop / tracing skip list) is covered by
//! `SignedHeaders`.
//!
//! It then:
//! 1. removes any stale `Authorization` header,
//! 2. sets `x-amz-date`,
//! 3. sets `x-amz-security-token` when the credentials carry a session token (and removes
//!    a stale one otherwise) so the token is always inside `SignedHeaders`,
//! 4. for service `s3`, sets `x-amz-content-sha256` to the payload hash,
//! 5. inserts `host` from the URI authority if no `Host` header is present,
//! 6. sets `Authorization: AWS4-HMAC-SHA256 Credential=…, SignedHeaders=…, Signature=…`.
//!
//! # Path canonicalisation
//!
//! * Service `s3`: the path is **not** normalised and is URI-encoded **once** (the wire
//!   path is percent-decoded, then each byte outside the RFC 3986 unreserved set — except
//!   `/` — is encoded). For conventionally encoded keys this equals the wire path.
//! * Every other service: the path is normalised (empty and `.` segments removed, `..`
//!   resolved, trailing `/` kept) and the *wire* path is URI-encoded again, which is the
//!   AWS "double encoding" (`%20` on the wire becomes `%2520` in the canonical request).
//!
//! The query string is percent-decoded and re-encoded per pair, then sorted by name and
//! value. `+` is treated as a literal plus sign (it is not decoded to a space).
//!
//! Before redirect re-signing call [`strip_sigv4_headers`].

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::header::{AUTHORIZATION, HOST};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use ring::{digest, hmac};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// SigV4 algorithm identifier.
pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// `x-amz-date` header name.
pub const X_AMZ_DATE: &str = "x-amz-date";
/// `x-amz-security-token` header name.
pub const X_AMZ_SECURITY_TOKEN: &str = "x-amz-security-token";
/// `x-amz-content-sha256` header name (S3 only).
pub const X_AMZ_CONTENT_SHA256: &str = "x-amz-content-sha256";
/// Lowercase hex SHA-256 of an empty payload.
pub const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Payload hash literal for S3 requests whose body is not hashed.
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// IMDS base endpoint (link-local; fetching it must be gated on `allow_metadata`).
pub const IMDS_ENDPOINT: &str = "http://169.254.169.254";
/// IMDSv2 session token path (`PUT`).
pub const IMDS_TOKEN_PATH: &str = "/latest/api/token";
/// IMDSv2 request header carrying the requested session-token TTL in seconds (on the `PUT`).
pub const IMDS_TOKEN_TTL_HEADER: &str = "x-aws-ec2-metadata-token-ttl-seconds";
/// IMDSv2 request header carrying the session token (on subsequent `GET`s).
pub const IMDS_TOKEN_HEADER: &str = "x-aws-ec2-metadata-token";
/// IMDS role-credentials path prefix; append the role name to fetch credentials JSON.
pub const IMDS_CREDENTIALS_PATH: &str = "/latest/meta-data/iam/security-credentials/";
/// STS API version used for `AssumeRoleWithWebIdentity`.
pub const STS_API_VERSION: &str = "2011-06-15";
/// Environment variable: access key id.
pub const ENV_ACCESS_KEY_ID: &str = "AWS_ACCESS_KEY_ID";
/// Environment variable: secret access key.
pub const ENV_SECRET_ACCESS_KEY: &str = "AWS_SECRET_ACCESS_KEY";
/// Environment variable: session token.
pub const ENV_SESSION_TOKEN: &str = "AWS_SESSION_TOKEN";
/// Environment variable: web-identity token file path.
pub const ENV_WEB_IDENTITY_TOKEN_FILE: &str = "AWS_WEB_IDENTITY_TOKEN_FILE";
/// Environment variable: role ARN for web-identity federation.
pub const ENV_ROLE_ARN: &str = "AWS_ROLE_ARN";
/// Environment variable: role session name for web-identity federation.
pub const ENV_ROLE_SESSION_NAME: &str = "AWS_ROLE_SESSION_NAME";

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

/// Errors raised while signing or parsing AWS credentials.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SigV4Error {
    /// Neither a `Host` header nor a URI authority is available.
    #[error("sigv4: request has no Host header and no URI authority")]
    MissingHost,
    /// A header value that must be signed is not visible ASCII / UTF-8.
    #[error("sigv4: header `{0}` has a non-UTF-8 value")]
    InvalidHeaderValue(String),
    /// A computed header value could not be represented as an HTTP header.
    #[error("sigv4: computed `{0}` header value is invalid")]
    InvalidComputedHeader(&'static str),
    /// The signing time is before the Unix epoch or after year 9999.
    #[error("sigv4: signing time out of range")]
    TimeOutOfRange,
    /// A required credential field / variable is missing or empty.
    #[error("sigv4: missing credential field `{0}`")]
    MissingCredentials(&'static str),
    /// The credential response body could not be parsed.
    #[error("sigv4: malformed credential response: {0}")]
    MalformedCredentials(String),
    /// The credential endpoint returned an error code (no secret material included).
    #[error("sigv4: credential endpoint returned error code `{0}`")]
    CredentialEndpointError(String),
    /// An RFC 3339 timestamp could not be parsed.
    #[error("sigv4: invalid RFC 3339 timestamp")]
    InvalidTimestamp,
}

/// AWS credentials used for SigV4 signing.
///
/// `Debug` never prints the secret key or session token, and only the first four
/// characters of the access key id. All string fields are zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SigV4Credentials {
    /// Access key id (`AKIA…` / `ASIA…`).
    pub access_key_id: String,
    /// Secret access key.
    pub secret_access_key: String,
    /// Session token for temporary credentials (signed as `x-amz-security-token`).
    pub session_token: Option<String>,
    /// Expiry of temporary credentials, if known.
    #[zeroize(skip)]
    pub expiration: Option<SystemTime>,
}

impl SigV4Credentials {
    /// Long-term credentials without a session token or expiry.
    #[must_use]
    pub fn new(access_key_id: impl Into<String>, secret_access_key: impl Into<String>) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token: None,
            expiration: None,
        }
    }

    /// Attach a session token.
    #[must_use]
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    /// Attach an expiry.
    #[must_use]
    pub fn with_expiration(mut self, expiration: SystemTime) -> Self {
        self.expiration = Some(expiration);
        self
    }

    /// `true` when `expiration` is set and `now + skew` is at or past it.
    #[must_use]
    pub fn expires_within(&self, now: SystemTime, skew: Duration) -> bool {
        self.expiration
            .is_some_and(|exp| now.checked_add(skew).is_none_or(|t| t >= exp))
    }
}

impl fmt::Debug for SigV4Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix: String = self.access_key_id.chars().take(4).collect();
        f.debug_struct("SigV4Credentials")
            .field("access_key_id", &format_args!("{prefix}[REDACTED]"))
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expiration", &self.expiration)
            .finish()
    }
}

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

/// Intermediate signing artefacts (exposed for tests and debugging).
///
/// `Debug` omits the canonical request and string-to-sign because the canonical request
/// may contain the session token.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningDetails {
    /// The canonical request.
    pub canonical_request: String,
    /// The string to sign.
    pub string_to_sign: String,
    /// `;`-joined lowercase signed header names.
    pub signed_headers: String,
    /// Lowercase hex signature.
    pub signature: String,
    /// Full `Authorization` header value.
    pub authorization: String,
}

impl fmt::Debug for SigningDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningDetails")
            .field("signed_headers", &self.signed_headers)
            .field("signature", &self.signature)
            .finish_non_exhaustive()
    }
}

/// SigV4 signer for one region / service pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Signer {
    /// AWS region, e.g. `us-east-1`.
    pub region: String,
    /// Service signing name, e.g. `s3`, `execute-api`.
    pub service: String,
}

impl SigV4Signer {
    /// Build a signer.
    #[must_use]
    pub fn new(region: impl Into<String>, service: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            service: service.into(),
        }
    }

    /// `true` for service `s3` (single URI encoding + `x-amz-content-sha256`).
    #[must_use]
    pub fn is_s3(&self) -> bool {
        self.service == "s3"
    }

    fn default_options(&self) -> CanonicalOptions {
        let s3 = self.is_s3();
        CanonicalOptions {
            normalize_path: !s3,
            double_encode_path: !s3,
        }
    }

    /// Sign the request in place. See the module docs for exactly which headers are
    /// added and how the path is canonicalised.
    ///
    /// `payload_sha256_hex` is the lowercase hex SHA-256 of the body ([`sha256_hex`]), or
    /// [`UNSIGNED_PAYLOAD`] for S3 unsigned-payload requests.
    ///
    /// # Errors
    /// [`SigV4Error::MissingHost`] when neither a `Host` header nor a URI authority exists,
    /// [`SigV4Error::InvalidHeaderValue`] for non-UTF-8 header values, or
    /// [`SigV4Error::TimeOutOfRange`] for an unrepresentable signing time.
    pub fn sign(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
        payload_sha256_hex: &str,
        creds: &SigV4Credentials,
        now: SystemTime,
    ) -> Result<(), SigV4Error> {
        self.sign_with_details(method, uri, headers, payload_sha256_hex, creds, now)
            .map(|_| ())
    }

    /// Like [`Self::sign`], but also returns the intermediate artefacts.
    ///
    /// # Errors
    /// Same as [`Self::sign`].
    pub fn sign_with_details(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
        payload_sha256_hex: &str,
        creds: &SigV4Credentials,
        now: SystemTime,
    ) -> Result<SigningDetails, SigV4Error> {
        if !headers.contains_key(HOST) {
            let authority = uri.authority().ok_or(SigV4Error::MissingHost)?;
            let host = authority
                .as_str()
                .rsplit_once('@')
                .map_or(authority.as_str(), |(_, h)| h);
            let value = HeaderValue::from_str(host)
                .map_err(|_| SigV4Error::InvalidComputedHeader("host"))?;
            headers.insert(HOST, value);
        }
        self.sign_request_target(
            method.as_str(),
            uri.path(),
            uri.query(),
            headers,
            payload_sha256_hex,
            creds,
            now,
            self.default_options(),
        )
    }

    /// Low-level signer over a raw request-target path (as it appears on the request line)
    /// and query. Used by the official test-vector harness, whose request lines contain raw
    /// (unencoded) characters that an [`Uri`] cannot hold. Requires a `Host` header.
    ///
    /// # Errors
    /// Same as [`Self::sign`].
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_request_target(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &mut HeaderMap,
        payload_sha256_hex: &str,
        creds: &SigV4Credentials,
        now: SystemTime,
        options: CanonicalOptions,
    ) -> Result<SigningDetails, SigV4Error> {
        if !headers.contains_key(HOST) {
            return Err(SigV4Error::MissingHost);
        }
        let (amz_date, date) = amz_dates(now)?;
        headers.remove(AUTHORIZATION);
        headers.insert(
            HeaderName::from_static(X_AMZ_DATE),
            HeaderValue::from_str(&amz_date)
                .map_err(|_| SigV4Error::InvalidComputedHeader(X_AMZ_DATE))?,
        );
        match &creds.session_token {
            Some(token) => {
                let mut value = HeaderValue::from_str(token)
                    .map_err(|_| SigV4Error::InvalidComputedHeader(X_AMZ_SECURITY_TOKEN))?;
                value.set_sensitive(true);
                headers.insert(HeaderName::from_static(X_AMZ_SECURITY_TOKEN), value);
            }
            None => {
                headers.remove(X_AMZ_SECURITY_TOKEN);
            }
        }
        if self.is_s3() {
            headers.insert(
                HeaderName::from_static(X_AMZ_CONTENT_SHA256),
                HeaderValue::from_str(payload_sha256_hex)
                    .map_err(|_| SigV4Error::InvalidComputedHeader(X_AMZ_CONTENT_SHA256))?,
            );
        }

        let (canonical_request, signed_headers) =
            canonical_request(method, path, query, headers, payload_sha256_hex, options)?;
        let scope = format!("{date}/{}/{}/aws4_request", self.region, self.service);
        let string_to_sign = string_to_sign(&amz_date, &scope, &canonical_request);
        let signature = self.signature(creds, &date, &string_to_sign);
        let authorization = format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            creds.access_key_id
        );
        let mut auth_value = HeaderValue::from_str(&authorization)
            .map_err(|_| SigV4Error::InvalidComputedHeader("authorization"))?;
        auth_value.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_value);
        Ok(SigningDetails {
            canonical_request,
            string_to_sign,
            signed_headers,
            signature,
            authorization,
        })
    }

    fn signature(&self, creds: &SigV4Credentials, date: &str, string_to_sign: &str) -> String {
        let mut seed = Zeroizing::new(String::with_capacity(4 + creds.secret_access_key.len()));
        seed.push_str("AWS4");
        seed.push_str(&creds.secret_access_key);
        let k_date = hmac_sha256(seed.as_bytes(), date.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, self.service.as_bytes());
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()))
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    Zeroizing::new(hmac::sign(&key, data).as_ref().to_vec())
}

/// Remove every SigV4 header (`authorization`, `x-amz-date`, `x-amz-security-token`,
/// `x-amz-content-sha256`) so the request can be re-signed (e.g. on a same-origin redirect).
pub fn strip_sigv4_headers(headers: &mut HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(X_AMZ_DATE);
    headers.remove(X_AMZ_SECURITY_TOKEN);
    headers.remove(X_AMZ_CONTENT_SHA256);
}

/// Lowercase hex SHA-256 of `data` (the SigV4 payload hash).
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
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
        uri_encode(&percent_decode(path), false)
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

fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (
                uri_encode(&percent_decode(k), true),
                uri_encode(&percent_decode(v), true),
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

/// AWS `UriEncode`: keep RFC 3986 unreserved bytes (and `/` unless `encode_slash`),
/// percent-encode everything else with uppercase hex.
#[doc(hidden)]
#[must_use]
pub fn uri_encode(input: &[u8], encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved || (b == b'/' && !encode_slash) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
    }
    out
}

/// Percent-decode (`%XX` only; `+` is left alone; malformed escapes are kept literally).
pub(crate) fn percent_decode(input: &str) -> Vec<u8> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (val(bytes[i + 1]), val(bytes[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Time helpers (shared with `azure`).
// ---------------------------------------------------------------------------

/// Broken-down UTC time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UtcTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// 0 = Sunday.
    pub weekday: u32,
}

pub(crate) fn utc_from_system_time(t: SystemTime) -> Result<UtcTime, SigV4Error> {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SigV4Error::TimeOutOfRange)?
        .as_secs();
    let secs = i64::try_from(secs).map_err(|_| SigV4Error::TimeOutOfRange)?;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if year > 9999 {
        return Err(SigV4Error::TimeOutOfRange);
    }
    // `rem` < 86_400 and `(days + 4).rem_euclid(7)` < 7, so the casts are lossless.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(UtcTime {
        year,
        month,
        day,
        hour: (rem / 3600) as u32,
        minute: (rem % 3600 / 60) as u32,
        second: (rem % 60) as u32,
        weekday: (days + 4).rem_euclid(7) as u32,
    })
}

/// Howard Hinnant's `civil_from_days`.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Howard Hinnant's `days_from_civil`.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `(x-amz-date "YYYYMMDDTHHMMSSZ", scope date "YYYYMMDD")`.
fn amz_dates(now: SystemTime) -> Result<(String, String), SigV4Error> {
    let t = utc_from_system_time(now)?;
    let date = format!("{:04}{:02}{:02}", t.year, t.month, t.day);
    let full = format!("{date}T{:02}{:02}{:02}Z", t.hour, t.minute, t.second);
    Ok((full, date))
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into a
/// [`SystemTime`]. Fractional seconds are truncated to nanoseconds.
///
/// # Errors
/// [`SigV4Error::InvalidTimestamp`] on any syntax error or a pre-epoch result.
pub fn parse_rfc3339(input: &str) -> Result<SystemTime, SigV4Error> {
    let err = || SigV4Error::InvalidTimestamp;
    let s = input.trim().as_bytes();
    let num = |range: std::ops::Range<usize>| -> Result<u32, SigV4Error> {
        let part = s.get(range).ok_or_else(err)?;
        if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
            return Err(err());
        }
        part.iter()
            .try_fold(0u32, |acc, b| {
                acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))
            })
            .ok_or_else(err)
    };
    if s.len() < 20
        || s[4] != b'-'
        || s[7] != b'-'
        || !matches!(s[10], b'T' | b't' | b' ')
        || s[13] != b':'
        || s[16] != b':'
    {
        return Err(err());
    }
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(i64::from(year), month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(err());
    }
    let mut i = 19;
    let mut nanos = 0u32;
    if s[i] == b'.' {
        i += 1;
        let start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            if i - start < 9 {
                nanos = nanos * 10 + u32::from(s[i] - b'0');
            }
            i += 1;
        }
        if i == start {
            return Err(err());
        }
        for _ in (i - start)..9 {
            nanos *= 10;
        }
    }
    let offset_secs: i64 = match s.get(i) {
        Some(b'Z' | b'z') if i + 1 == s.len() => 0,
        Some(sign @ (b'+' | b'-')) if i + 6 == s.len() && s[i + 3] == b':' => {
            let (oh, om) = (num(i + 1..i + 3)?, num(i + 4..i + 6)?);
            if oh > 23 || om > 59 {
                return Err(err());
            }
            let off = i64::from(oh * 3600 + om * 60);
            if *sign == b'+' { off } else { -off }
        }
        _ => return Err(err()),
    };
    let days = days_from_civil(i64::from(year), month, day);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
        - offset_secs;
    let secs = u64::try_from(secs).map_err(|_| err())?;
    UNIX_EPOCH
        .checked_add(Duration::new(secs, nanos))
        .ok_or_else(err)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 31,
    }
}

// ---------------------------------------------------------------------------
// Credential sources (pure parsers; no HTTP).
// ---------------------------------------------------------------------------

/// Read static credentials from environment-style lookups
/// (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`).
/// Empty values count as missing.
///
/// # Errors
/// [`SigV4Error::MissingCredentials`] naming the first missing required variable.
pub fn credentials_from_env(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<SigV4Credentials, SigV4Error> {
    let get = |name: &str| lookup(name).filter(|v| !v.is_empty());
    let access_key_id =
        get(ENV_ACCESS_KEY_ID).ok_or(SigV4Error::MissingCredentials(ENV_ACCESS_KEY_ID))?;
    let secret_access_key =
        get(ENV_SECRET_ACCESS_KEY).ok_or(SigV4Error::MissingCredentials(ENV_SECRET_ACCESS_KEY))?;
    Ok(SigV4Credentials {
        access_key_id,
        secret_access_key,
        session_token: get(ENV_SESSION_TOKEN),
        expiration: None,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImdsCredentialsJson {
    code: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    token: Option<String>,
    expiration: Option<String>,
}

/// Parse the IMDS `/latest/meta-data/iam/security-credentials/<role>` JSON document
/// (`AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration`; `Code` must be `Success`
/// when present).
///
/// # Errors
/// [`SigV4Error::MalformedCredentials`], [`SigV4Error::CredentialEndpointError`],
/// [`SigV4Error::MissingCredentials`], or [`SigV4Error::InvalidTimestamp`].
pub fn parse_imds_credentials_json(body: &[u8]) -> Result<SigV4Credentials, SigV4Error> {
    let mut doc: ImdsCredentialsJson = serde_json::from_slice(body).map_err(|e| {
        SigV4Error::MalformedCredentials(format!("IMDS JSON: {}", e.classify_name()))
    })?;
    if let Some(code) = doc.code.take()
        && code != "Success"
    {
        zeroize_opt(&mut doc.secret_access_key);
        zeroize_opt(&mut doc.token);
        return Err(SigV4Error::CredentialEndpointError(code));
    }
    let expiration = doc.expiration.as_deref().map(parse_rfc3339).transpose();
    let mut creds = UncheckedCredentials {
        access_key_id: doc
            .access_key_id
            .take()
            .filter(|v| !v.is_empty())
            .ok_or(SigV4Error::MissingCredentials("AccessKeyId")),
        secret_access_key: doc.secret_access_key.take().unwrap_or_default(),
        session_token: doc.token.take().filter(|v| !v.is_empty()),
        expiration: None,
    }
    .into_checked()?;
    creds.expiration = expiration?;
    Ok(creds)
}

fn zeroize_opt(v: &mut Option<String>) {
    if let Some(s) = v.as_mut() {
        s.zeroize();
    }
}

trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "io error",
            serde_json::error::Category::Syntax => "syntax error",
            serde_json::error::Category::Data => "unexpected data",
            serde_json::error::Category::Eof => "unexpected end of input",
        }
    }
}

/// Parse an STS `AssumeRoleWithWebIdentity` XML response (`AccessKeyId`, `SecretAccessKey`,
/// `SessionToken`, `Expiration` inside `<Credentials>`). An `<ErrorResponse>` yields
/// [`SigV4Error::CredentialEndpointError`] carrying only the error `<Code>`.
///
/// # Errors
/// [`SigV4Error::MalformedCredentials`], [`SigV4Error::CredentialEndpointError`],
/// [`SigV4Error::MissingCredentials`], or [`SigV4Error::InvalidTimestamp`].
pub fn parse_assume_role_with_web_identity_xml(
    body: &[u8],
) -> Result<SigV4Credentials, SigV4Error> {
    let text = std::str::from_utf8(body)
        .map_err(|_| SigV4Error::MalformedCredentials("STS XML is not UTF-8".to_owned()))?;
    if text.contains("<ErrorResponse") {
        let code = xml_tag(text, "Code").unwrap_or_else(|| "Unknown".to_owned());
        return Err(SigV4Error::CredentialEndpointError(code));
    }
    let creds_block = xml_inner(text, "Credentials").ok_or_else(|| {
        SigV4Error::MalformedCredentials("STS XML has no <Credentials> element".to_owned())
    })?;
    let expiration = xml_tag(creds_block, "Expiration")
        .as_deref()
        .map(parse_rfc3339)
        .transpose()?;
    UncheckedCredentials {
        access_key_id: xml_tag(creds_block, "AccessKeyId")
            .filter(|v| !v.is_empty())
            .ok_or(SigV4Error::MissingCredentials("AccessKeyId")),
        secret_access_key: xml_tag(creds_block, "SecretAccessKey").unwrap_or_default(),
        session_token: xml_tag(creds_block, "SessionToken").filter(|v| !v.is_empty()),
        expiration,
    }
    .into_checked()
}

/// Builder intermediate that carries a fallible access key id and validates the secret.
struct UncheckedCredentials {
    access_key_id: Result<String, SigV4Error>,
    secret_access_key: String,
    session_token: Option<String>,
    expiration: Option<SystemTime>,
}

impl UncheckedCredentials {
    fn into_checked(mut self) -> Result<SigV4Credentials, SigV4Error> {
        let access_key_id = match std::mem::replace(&mut self.access_key_id, Ok(String::new())) {
            Ok(id) => id,
            Err(e) => {
                self.secret_access_key.zeroize();
                zeroize_opt(&mut self.session_token);
                return Err(e);
            }
        };
        if self.secret_access_key.is_empty() {
            zeroize_opt(&mut self.session_token);
            return Err(SigV4Error::MissingCredentials("SecretAccessKey"));
        }
        Ok(SigV4Credentials {
            access_key_id,
            secret_access_key: std::mem::take(&mut self.secret_access_key),
            session_token: self.session_token.take(),
            expiration: self.expiration,
        })
    }
}

/// Inner text of the first `<tag>…</tag>` element (no attributes on the open tag), or
/// `None`.
fn xml_inner<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    Some(&text[start..end])
}

/// Trimmed, entity-unescaped text of the first `<tag>…</tag>` element.
fn xml_tag(text: &str, tag: &str) -> Option<String> {
    xml_inner(text, tag).map(|v| xml_unescape(v.trim()))
}

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Build the form-encoded STS `AssumeRoleWithWebIdentity` body
/// (`Action`, `RoleArn`, `RoleSessionName`, `Version=2011-06-15`, `WebIdentityToken`)
/// wrapped in [`Zeroizing<String>`].
#[must_use]
pub fn build_assume_role_with_web_identity_form_body(
    role_arn: &str,
    session_name: &str,
    web_identity_token: &str,
) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "Action=AssumeRoleWithWebIdentity&RoleArn={}&RoleSessionName={}&Version={STS_API_VERSION}&WebIdentityToken={}",
        uri_encode(role_arn.as_bytes(), true),
        uri_encode(session_name.as_bytes(), true),
        uri_encode(web_identity_token.as_bytes(), true),
    ))
}

/// Build the form-encoded STS `AssumeRoleWithWebIdentity` query string
/// (`Action`, `RoleArn`, `RoleSessionName`, `Version=2011-06-15`, `WebIdentityToken`),
/// usable as a GET query or a POST `application/x-www-form-urlencoded` body.
///
/// The result contains the web-identity token; treat it as a secret.
#[must_use]
pub fn build_assume_role_with_web_identity_query(
    role_arn: &str,
    session_name: &str,
    web_identity_token: &str,
) -> String {
    build_assume_role_with_web_identity_form_body(role_arn, session_name, web_identity_token)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS_KEY: &str = "AKIDEXAMPLE";
    const SECRET: &str = "test-secret-not-real";
    const TOKEN: &str = "test-session-token-not-real";

    fn now() -> SystemTime {
        // 2015-08-30T12:36:00Z
        UNIX_EPOCH + Duration::from_secs(1_440_938_160)
    }

    fn creds() -> SigV4Credentials {
        SigV4Credentials::new(ACCESS_KEY, SECRET)
    }

    fn sign(service: &str, uri: &str, creds: &SigV4Credentials) -> (HeaderMap, SigningDetails) {
        let signer = SigV4Signer::new("us-east-1", service);
        let mut headers = HeaderMap::new();
        let details = signer
            .sign_with_details(
                &Method::GET,
                &uri.parse().unwrap(),
                &mut headers,
                EMPTY_PAYLOAD_SHA256,
                creds,
                now(),
            )
            .unwrap();
        (headers, details)
    }

    fn canonical_path_line(details: &SigningDetails) -> &str {
        details.canonical_request.lines().nth(1).unwrap()
    }

    #[test]
    fn s3_single_encodes_and_non_s3_double_encodes_the_path() {
        let uri = "https://bucket.example.com/my%20dir/a%2Bb.txt";
        let (_, s3) = sign("s3", uri, &creds());
        let (_, api) = sign("execute-api", uri, &creds());
        assert_eq!(canonical_path_line(&s3), "/my%20dir/a%2Bb.txt");
        assert_eq!(canonical_path_line(&api), "/my%2520dir/a%252Bb.txt");
        assert_ne!(s3.signature, api.signature);
    }

    #[test]
    fn s3_does_not_normalize_but_other_services_do() {
        let uri = "https://bucket.example.com/a//./b/../c";
        let (_, s3) = sign("s3", uri, &creds());
        let (_, api) = sign("execute-api", uri, &creds());
        assert_eq!(canonical_path_line(&s3), "/a//./b/../c");
        assert_eq!(canonical_path_line(&api), "/a/c");
    }

    #[test]
    fn content_sha256_header_only_for_s3() {
        let (s3_headers, s3) = sign("s3", "https://b.example.com/k", &creds());
        assert_eq!(
            s3_headers.get(X_AMZ_CONTENT_SHA256).unwrap(),
            EMPTY_PAYLOAD_SHA256
        );
        assert_eq!(s3.signed_headers, "host;x-amz-content-sha256;x-amz-date");

        let (api_headers, api) = sign("execute-api", "https://b.example.com/k", &creds());
        assert!(api_headers.get(X_AMZ_CONTENT_SHA256).is_none());
        assert_eq!(api.signed_headers, "host;x-amz-date");
    }

    #[test]
    fn session_token_is_signed_and_stale_token_removed() {
        let with_token = creds().with_session_token(TOKEN);
        let (mut headers, details) = sign("sts", "https://sts.example.com/", &with_token);
        assert_eq!(headers.get(X_AMZ_SECURITY_TOKEN).unwrap(), TOKEN);
        assert_eq!(
            details.signed_headers,
            "host;x-amz-date;x-amz-security-token"
        );
        assert!(
            details
                .authorization
                .contains("SignedHeaders=host;x-amz-date;x-amz-security-token,")
        );

        let signer = SigV4Signer::new("us-east-1", "sts");
        signer
            .sign(
                &Method::GET,
                &"https://sts.example.com/".parse().unwrap(),
                &mut headers,
                EMPTY_PAYLOAD_SHA256,
                &creds(),
                now(),
            )
            .unwrap();
        assert!(headers.get(X_AMZ_SECURITY_TOKEN).is_none());
    }

    #[test]
    fn host_is_derived_from_authority_or_taken_from_existing_header() {
        let (headers, details) = sign("svc", "https://user@api.example.com:8443/x", &creds());
        assert_eq!(headers.get(HOST).unwrap(), "api.example.com:8443");
        assert!(
            details
                .canonical_request
                .contains("\nhost:api.example.com:8443\n")
        );

        let signer = SigV4Signer::new("us-east-1", "svc");
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("override.example.com"));
        let details = signer
            .sign_with_details(
                &Method::GET,
                &"https://api.example.com/x".parse().unwrap(),
                &mut headers,
                EMPTY_PAYLOAD_SHA256,
                &creds(),
                now(),
            )
            .unwrap();
        assert!(
            details
                .canonical_request
                .contains("\nhost:override.example.com\n")
        );

        let mut headers = HeaderMap::new();
        let err = signer
            .sign(
                &Method::GET,
                &"/relative".parse().unwrap(),
                &mut headers,
                EMPTY_PAYLOAD_SHA256,
                &creds(),
                now(),
            )
            .unwrap_err();
        assert_eq!(err, SigV4Error::MissingHost);
    }

    #[test]
    fn authorization_header_and_date_are_set() {
        let (headers, details) = sign("svc", "https://api.example.com/", &creds());
        assert_eq!(headers.get(X_AMZ_DATE).unwrap(), "20150830T123600Z");
        let auth = headers.get(AUTHORIZATION).unwrap();
        assert!(auth.is_sensitive());
        assert_eq!(auth.to_str().unwrap(), details.authorization);
        assert!(details.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/svc/aws4_request, \
             SignedHeaders=host;x-amz-date, Signature="
        ));
        assert_eq!(details.signature.len(), 64);
    }

    #[test]
    fn user_agent_and_hop_by_hop_headers_are_not_signed() {
        let signer = SigV4Signer::new("us-east-1", "svc");
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", HeaderValue::from_static("loadbench"));
        headers.insert("connection", HeaderValue::from_static("keep-alive"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        let details = signer
            .sign_with_details(
                &Method::POST,
                &"https://api.example.com/".parse().unwrap(),
                &mut headers,
                &sha256_hex(b"{}"),
                &creds(),
                now(),
            )
            .unwrap();
        assert_eq!(details.signed_headers, "content-type;host;x-amz-date");
    }

    #[test]
    fn strip_removes_only_sigv4_headers() {
        let (mut headers, _) = sign(
            "s3",
            "https://b.example.com/k",
            &creds().with_session_token(TOKEN),
        );
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        strip_sigv4_headers(&mut headers);
        for name in [
            "authorization",
            X_AMZ_DATE,
            X_AMZ_SECURITY_TOKEN,
            X_AMZ_CONTENT_SHA256,
        ] {
            assert!(headers.get(name).is_none(), "{name} must be stripped");
        }
        assert_eq!(headers.len(), 2);
        assert!(headers.contains_key(HOST));
        assert!(headers.contains_key("content-type"));
    }

    #[test]
    fn query_is_decoded_reencoded_and_sorted() {
        assert_eq!(
            canonical_query("b=2&a=x%2fy&a=1&flag&c=sp%20ace+plus"),
            "a=1&a=x%2Fy&b=2&c=sp%20ace%2Bplus&flag="
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let c = SigV4Credentials::new("AKIATESTNOTREAL00000", SECRET).with_session_token(TOKEN);
        let dbg = format!("{c:?}");
        assert!(!dbg.contains(SECRET));
        assert!(!dbg.contains(TOKEN));
        assert!(!dbg.contains("AKIATESTNOTREAL00000"));
        assert!(dbg.contains("AKIA[REDACTED]"));

        let (_, details) = sign(
            "svc",
            "https://a.example.com/",
            &creds().with_session_token(TOKEN),
        );
        assert!(!format!("{details:?}").contains(TOKEN));
    }

    #[test]
    fn zeroize_clears_secret_fields() {
        let mut c = creds().with_session_token(TOKEN);
        c.zeroize();
        assert!(c.access_key_id.is_empty());
        assert!(c.secret_access_key.is_empty());
        assert!(c.session_token.is_none());
    }

    #[test]
    fn env_credentials() {
        let env = |name: &str| match name {
            ENV_ACCESS_KEY_ID => Some(ACCESS_KEY.to_owned()),
            ENV_SECRET_ACCESS_KEY => Some(SECRET.to_owned()),
            ENV_SESSION_TOKEN => Some(TOKEN.to_owned()),
            _ => None,
        };
        let c = credentials_from_env(env).unwrap();
        assert_eq!(c.access_key_id, ACCESS_KEY);
        assert_eq!(c.secret_access_key, SECRET);
        assert_eq!(c.session_token.as_deref(), Some(TOKEN));

        let missing =
            credentials_from_env(|name| (name == ENV_ACCESS_KEY_ID).then(|| ACCESS_KEY.to_owned()))
                .unwrap_err();
        assert_eq!(
            missing,
            SigV4Error::MissingCredentials(ENV_SECRET_ACCESS_KEY)
        );
        let empty = credentials_from_env(|_| Some(String::new())).unwrap_err();
        assert_eq!(empty, SigV4Error::MissingCredentials(ENV_ACCESS_KEY_ID));
    }

    #[test]
    fn imds_json_is_parsed() {
        let body = br#"{
            "Code" : "Success",
            "LastUpdated" : "2024-01-01T00:00:00Z",
            "Type" : "AWS-HMAC",
            "AccessKeyId" : "ASIATESTNOTREAL",
            "SecretAccessKey" : "test-secret-not-real",
            "Token" : "test-session-token-not-real",
            "Expiration" : "2024-01-01T06:00:00Z"
        }"#;
        let c = parse_imds_credentials_json(body).unwrap();
        assert_eq!(c.access_key_id, "ASIATESTNOTREAL");
        assert_eq!(c.secret_access_key, SECRET);
        assert_eq!(c.session_token.as_deref(), Some(TOKEN));
        let exp = UNIX_EPOCH + Duration::from_secs(1_704_088_800);
        assert_eq!(c.expiration, Some(exp));
        let skew = Duration::from_secs(300);
        assert!(c.expires_within(exp - Duration::from_secs(200), skew));
        assert!(!c.expires_within(exp - Duration::from_secs(400), skew));
    }

    #[test]
    fn imds_json_errors() {
        assert_eq!(
            parse_imds_credentials_json(br#"{"Code":"AssumeRoleUnauthorizedAccess"}"#).unwrap_err(),
            SigV4Error::CredentialEndpointError("AssumeRoleUnauthorizedAccess".to_owned())
        );
        assert_eq!(
            parse_imds_credentials_json(br#"{"Code":"Success","SecretAccessKey":"x"}"#)
                .unwrap_err(),
            SigV4Error::MissingCredentials("AccessKeyId")
        );
        assert_eq!(
            parse_imds_credentials_json(br#"{"AccessKeyId":"A"}"#).unwrap_err(),
            SigV4Error::MissingCredentials("SecretAccessKey")
        );
        let err = parse_imds_credentials_json(br#"{"SecretAccessKey":"test-secret-not-real""#)
            .unwrap_err();
        assert!(matches!(err, SigV4Error::MalformedCredentials(_)));
        assert!(!err.to_string().contains(SECRET));
        assert_eq!(
            parse_imds_credentials_json(
                br#"{"AccessKeyId":"A","SecretAccessKey":"s","Expiration":"tomorrow"}"#
            )
            .unwrap_err(),
            SigV4Error::InvalidTimestamp
        );
    }

    #[test]
    fn sts_xml_is_parsed() {
        let body = br#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>system:serviceaccount:ns:sa</SubjectFromWebIdentityToken>
    <Credentials>
      <SessionToken>test-session&amp;token-not-real</SessionToken>
      <SecretAccessKey>test-secret-not-real</SecretAccessKey>
      <Expiration>2024-01-01T07:00:00+01:00</Expiration>
      <AccessKeyId>ASIATESTNOTREAL</AccessKeyId>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>"#;
        let c = parse_assume_role_with_web_identity_xml(body).unwrap();
        assert_eq!(c.access_key_id, "ASIATESTNOTREAL");
        assert_eq!(c.secret_access_key, SECRET);
        assert_eq!(
            c.session_token.as_deref(),
            Some("test-session&token-not-real")
        );
        assert_eq!(
            c.expiration,
            Some(UNIX_EPOCH + Duration::from_secs(1_704_088_800))
        );
    }

    #[test]
    fn sts_xml_errors() {
        let body = b"<ErrorResponse><Error><Type>Sender</Type><Code>InvalidIdentityToken</Code>\
                     <Message>bad</Message></Error></ErrorResponse>";
        assert_eq!(
            parse_assume_role_with_web_identity_xml(body).unwrap_err(),
            SigV4Error::CredentialEndpointError("InvalidIdentityToken".to_owned())
        );
        assert!(matches!(
            parse_assume_role_with_web_identity_xml(b"<Other/>").unwrap_err(),
            SigV4Error::MalformedCredentials(_)
        ));
        assert_eq!(
            parse_assume_role_with_web_identity_xml(
                b"<Credentials><SecretAccessKey>s</SecretAccessKey></Credentials>"
            )
            .unwrap_err(),
            SigV4Error::MissingCredentials("AccessKeyId")
        );
    }

    #[test]
    fn web_identity_query_is_form_encoded() {
        let q = build_assume_role_with_web_identity_query(
            "arn:aws:iam::123456789012:role/test role",
            "loadbench-session",
            "header.pay+load/sig=",
        );
        assert_eq!(
            q,
            "Action=AssumeRoleWithWebIdentity\
             &RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Ftest%20role\
             &RoleSessionName=loadbench-session&Version=2011-06-15\
             &WebIdentityToken=header.pay%2Bload%2Fsig%3D"
        );
    }

    #[test]
    fn imds_constants() {
        assert_eq!(IMDS_TOKEN_PATH, "/latest/api/token");
        assert_eq!(IMDS_TOKEN_HEADER, "x-aws-ec2-metadata-token");
        assert_eq!(
            IMDS_TOKEN_TTL_HEADER,
            "x-aws-ec2-metadata-token-ttl-seconds"
        );
    }

    #[test]
    fn rfc3339_parsing() {
        let base = UNIX_EPOCH + Duration::from_secs(1_440_938_160);
        assert_eq!(parse_rfc3339("2015-08-30T12:36:00Z").unwrap(), base);
        assert_eq!(parse_rfc3339("2015-08-30t12:36:00z").unwrap(), base);
        assert_eq!(parse_rfc3339("2015-08-30T14:36:00+02:00").unwrap(), base);
        assert_eq!(parse_rfc3339("2015-08-30T07:06:00-05:30").unwrap(), base);
        assert_eq!(
            parse_rfc3339("2015-08-30T12:36:00.250Z").unwrap(),
            base + Duration::from_millis(250)
        );
        assert_eq!(
            parse_rfc3339("2000-02-29T00:00:00Z").unwrap(),
            UNIX_EPOCH + Duration::from_secs(951_782_400)
        );
        for bad in [
            "",
            "2015-08-30",
            "2015-08-30T12:36:00",
            "2015-13-01T00:00:00Z",
            "2015-02-29T00:00:00Z",
            "2015-08-30T24:00:00Z",
            "2015-08-30T12:36:00.Z",
            "2015-08-30T12:36:00+0200",
            "1969-12-31T23:59:59Z",
            "2015-08-30T12:36:00Zjunk",
        ] {
            assert_eq!(
                parse_rfc3339(bad),
                Err(SigV4Error::InvalidTimestamp),
                "{bad}"
            );
        }
    }

    #[test]
    fn utc_breakdown_and_amz_dates() {
        let t = utc_from_system_time(now()).unwrap();
        assert_eq!(
            (t.year, t.month, t.day, t.hour, t.minute, t.second),
            (2015, 8, 30, 12, 36, 0)
        );
        assert_eq!(t.weekday, 0, "2015-08-30 was a Sunday");
        assert_eq!(
            amz_dates(now()).unwrap(),
            ("20150830T123600Z".to_owned(), "20150830".to_owned())
        );
        assert_eq!(
            amz_dates(UNIX_EPOCH - Duration::from_secs(1)),
            Err(SigV4Error::TimeOutOfRange)
        );
    }

    #[test]
    fn percent_decode_handles_malformed_escapes() {
        assert_eq!(percent_decode("a%20b%2"), b"a b%2");
        assert_eq!(percent_decode("%zz%41"), b"%zzA");
        assert_eq!(percent_decode("+"), b"+");
    }
}
