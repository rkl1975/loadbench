//! AWS SigV4 request signer, credential value type, and signing error definitions.

use std::fmt;
use std::time::{Duration, SystemTime};

use http::header::{AUTHORIZATION, HOST};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use ring::hmac;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::canonical::{CanonicalOptions, canonical_request, string_to_sign};
use super::datetime::amz_dates;
use crate::util::crypto::bytes_to_lower_hex;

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
    /// `payload_sha256_hex` is the lowercase hex SHA-256 of the body ([`crate::util::crypto::sha256_hex`]), or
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
