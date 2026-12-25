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
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};
use ring::hmac;
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::util::crypto::bytes_to_lower_hex;
pub use crate::util::crypto::sha256_hex;
use crate::util::datetime::{UtcDateTime, parse_rfc3339_nanos};
use crate::util::text::percent_decode_lenient;

/// SigV4 algorithm identifier.
pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// `x-amz-date` header name.
pub const X_AMZ_DATE: &str = "x-amz-date";
/// `x-amz-security-token` header name.
pub const X_AMZ_SECURITY_TOKEN: &str = "x-amz-security-token";
/// `x-amz-content-sha256` header name (S3 only).
pub const X_AMZ_CONTENT_SHA256: &str = "x-amz-content-sha256";
/// Lowercase hex SHA-256 of an empty payload.
// allow-public-api: SigV4 public signing constant used by sigv4_vectors integration tests
pub const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Payload hash literal for S3 requests whose body is not hashed.
// allow-public-api: SigV4 public S3 unsigned-payload signing constant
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
        bytes_to_lower_hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()))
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

fn canonical_query(query: &str) -> String {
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

// ---------------------------------------------------------------------------
// Time helpers.
// ---------------------------------------------------------------------------

/// `(x-amz-date "YYYYMMDDTHHMMSSZ", scope date "YYYYMMDD")`.
fn amz_dates(now: SystemTime) -> Result<(String, String), SigV4Error> {
    let t = UtcDateTime::from_system_time(now).ok_or(SigV4Error::TimeOutOfRange)?;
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
    let nanos = parse_rfc3339_nanos(input, true).ok_or(SigV4Error::InvalidTimestamp)?;
    let secs =
        u64::try_from(nanos.div_euclid(1_000_000_000)).map_err(|_| SigV4Error::InvalidTimestamp)?;
    let subsec =
        u32::try_from(nanos.rem_euclid(1_000_000_000)).map_err(|_| SigV4Error::InvalidTimestamp)?;
    UNIX_EPOCH
        .checked_add(Duration::new(secs, subsec))
        .ok_or(SigV4Error::InvalidTimestamp)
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
#[cfg(test)]
#[must_use]
pub(crate) fn build_assume_role_with_web_identity_query(
    role_arn: &str,
    session_name: &str,
    web_identity_token: &str,
) -> String {
    build_assume_role_with_web_identity_form_body(role_arn, session_name, web_identity_token)
        .to_string()
}

#[cfg(test)]
#[path = "sigv4_tests.rs"]
mod tests;
