//! Pure-Rust (`ring`) AWS Signature Version 4 request signing plus pure credential parsers.
//!
//! # Signing API
//!
//! [`SigV4Signer::sign`] signs a request **in place**: it takes the method, the request
//! [`http::Uri`] (wire form, i.e. already percent-encoded), the mutable [`http::HeaderMap`],
//! the lowercase hex SHA-256 of the payload (see [`sha256_hex`], [`EMPTY_PAYLOAD_SHA256`],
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

mod canonical;
mod credentials;
mod datetime;
mod signer;

pub use canonical::{CanonicalOptions, canonical_request, string_to_sign, uri_encode};
#[cfg(test)]
pub(crate) use credentials::build_assume_role_with_web_identity_query;
pub use credentials::{
    ENV_ACCESS_KEY_ID, ENV_ROLE_ARN, ENV_ROLE_SESSION_NAME, ENV_SECRET_ACCESS_KEY,
    ENV_SESSION_TOKEN, ENV_WEB_IDENTITY_TOKEN_FILE, IMDS_CREDENTIALS_PATH, IMDS_ENDPOINT,
    IMDS_TOKEN_HEADER, IMDS_TOKEN_PATH, IMDS_TOKEN_TTL_HEADER, STS_API_VERSION,
    build_assume_role_with_web_identity_form_body, credentials_from_env,
    parse_assume_role_with_web_identity_xml, parse_imds_credentials_json,
};
pub use datetime::parse_rfc3339;
pub use signer::{
    ALGORITHM, EMPTY_PAYLOAD_SHA256, SigV4Credentials, SigV4Error, SigV4Signer, SigningDetails,
    UNSIGNED_PAYLOAD, X_AMZ_CONTENT_SHA256, X_AMZ_DATE, X_AMZ_SECURITY_TOKEN, strip_sigv4_headers,
};

pub use crate::util::crypto::sha256_hex;

#[cfg(test)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use http::header::{AUTHORIZATION, HOST};
#[cfg(test)]
use http::{HeaderMap, HeaderValue, Method};
#[cfg(test)]
use zeroize::Zeroize;

#[cfg(test)]
use self::canonical::canonical_query;
#[cfg(test)]
use self::datetime::amz_dates;
#[cfg(test)]
use crate::util::datetime::UtcDateTime;
#[cfg(test)]
use crate::util::text::percent_decode_lenient;

#[cfg(test)]
#[path = "sigv4_tests.rs"]
mod tests;
