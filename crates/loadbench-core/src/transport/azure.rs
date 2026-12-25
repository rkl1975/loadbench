//! Azure Blob Storage request authentication: Shared Key (`ring` HMAC-SHA256) and SAS.
//!
//! [`sign_shared_key`] implements the Blob service Shared Key string-to-sign (service
//! version 2009-09-19 and later):
//!
//! ```text
//! VERB\n
//! Content-Encoding\n Content-Language\n Content-Length\n Content-MD5\n Content-Type\n
//! Date\n If-Modified-Since\n If-Match\n If-None-Match\n If-Unmodified-Since\n Range\n
//! CanonicalizedHeaders   (each "x-ms-name:value\n", sorted, lowercase names)
//! CanonicalizedResource  ("/account/path" + "\nname:v1,v2" per sorted lowercase query param)
//! ```
//!
//! `Content-Length` is empty when zero. `Date` is always empty because `x-ms-date` is set.
//! Call [`strip_azure_auth_headers`] before re-signing (e.g. on a same-origin redirect).

use std::fmt;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::header::{AUTHORIZATION, HeaderName};
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderValue, Method, Uri};
use ring::hmac;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::sigv4::{percent_decode, utc_from_system_time};

/// `x-ms-version` sent when the request does not already carry one.
pub const AZURE_STORAGE_VERSION: &str = "2021-08-06";
/// `x-ms-date` header name.
pub const X_MS_DATE: &str = "x-ms-date";
/// `x-ms-version` header name.
pub const X_MS_VERSION: &str = "x-ms-version";

/// Standard headers, in string-to-sign order, after `VERB` and excluding `Content-Length`
/// (which comes from the explicit argument) — `None` marks the `Content-Length` slot.
const STANDARD_HEADERS: &[Option<&str>] = &[
    Some("content-encoding"),
    Some("content-language"),
    None,
    Some("content-md5"),
    Some("content-type"),
    Some("date"),
    Some("if-modified-since"),
    Some("if-match"),
    Some("if-none-match"),
    Some("if-unmodified-since"),
    Some("range"),
];

/// Errors raised while signing Azure requests or applying SAS tokens.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AzureSignError {
    /// The account key is not valid base64.
    #[error("azure: account key is not valid base64")]
    InvalidKey,
    /// The account name is empty or contains characters other than `[a-z0-9]`.
    #[error("azure: invalid storage account name")]
    InvalidAccount,
    /// The signing time is before the Unix epoch or unrepresentable.
    #[error("azure: signing time out of range")]
    TimeOutOfRange,
    /// A header value that must be signed is not visible ASCII / UTF-8.
    #[error("azure: header `{0}` has a non-UTF-8 value")]
    InvalidHeaderValue(String),
    /// A computed header value could not be represented as an HTTP header.
    #[error("azure: computed `{0}` header value is invalid")]
    InvalidComputedHeader(&'static str),
    /// The SAS token produced an invalid URI.
    #[error("azure: SAS token produces an invalid URI")]
    InvalidSas,
}

/// Azure Storage Shared Key credentials.
///
/// `Debug` prints the account name but never the key; the key is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AzureSharedKeyCredentials {
    /// Storage account name.
    pub account: String,
    /// Base64-encoded account key.
    pub key_b64: String,
}

impl AzureSharedKeyCredentials {
    /// Build credentials.
    #[must_use]
    pub fn new(account: impl Into<String>, key_b64: impl Into<String>) -> Self {
        Self {
            account: account.into(),
            key_b64: key_b64.into(),
        }
    }
}

impl fmt::Debug for AzureSharedKeyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzureSharedKeyCredentials")
            .field("account", &self.account)
            .field("key_b64", &"[REDACTED]")
            .finish()
    }
}

/// Sign an Azure Blob request in place with Shared Key.
///
/// Sets `x-ms-date` (RFC 1123, from `now`) and `x-ms-version` ([`AZURE_STORAGE_VERSION`])
/// when absent, then sets `Authorization: SharedKey <account>:<base64 HMAC-SHA256>`.
/// `content_length` is the exact body length that will be sent.
///
/// # Errors
/// [`AzureSignError::InvalidKey`], [`AzureSignError::InvalidAccount`],
/// [`AzureSignError::TimeOutOfRange`], or [`AzureSignError::InvalidHeaderValue`].
pub fn sign_shared_key(
    method: &Method,
    uri: &Uri,
    headers: &mut HeaderMap,
    content_length: u64,
    creds: &AzureSharedKeyCredentials,
    now: SystemTime,
) -> Result<(), AzureSignError> {
    shared_key_string_to_sign_and_sign(method, uri, headers, content_length, creds, now).map(|_| ())
}

/// Like [`sign_shared_key`], but returns the string-to-sign (for tests / debugging).
///
/// # Errors
/// Same as [`sign_shared_key`].
#[doc(hidden)]
pub fn shared_key_string_to_sign_and_sign(
    method: &Method,
    uri: &Uri,
    headers: &mut HeaderMap,
    content_length: u64,
    creds: &AzureSharedKeyCredentials,
    now: SystemTime,
) -> Result<String, AzureSignError> {
    if creds.account.is_empty()
        || !creds
            .account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(AzureSignError::InvalidAccount);
    }
    let key = Zeroizing::new(
        BASE64
            .decode(creds.key_b64.trim())
            .map_err(|_| AzureSignError::InvalidKey)?,
    );

    headers.remove(AUTHORIZATION);
    if !headers.contains_key(X_MS_DATE) {
        let date = rfc1123(now)?;
        headers.insert(
            HeaderName::from_static(X_MS_DATE),
            HeaderValue::from_str(&date)
                .map_err(|_| AzureSignError::InvalidComputedHeader(X_MS_DATE))?,
        );
    }
    if !headers.contains_key(X_MS_VERSION) {
        headers.insert(
            HeaderName::from_static(X_MS_VERSION),
            HeaderValue::from_static(AZURE_STORAGE_VERSION),
        );
    }

    let string_to_sign = string_to_sign(method, uri, headers, content_length, &creds.account)?;
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &key);
    let signature = BASE64.encode(hmac::sign(&hmac_key, string_to_sign.as_bytes()).as_ref());
    let mut value = HeaderValue::from_str(&format!("SharedKey {}:{signature}", creds.account))
        .map_err(|_| AzureSignError::InvalidComputedHeader("authorization"))?;
    value.set_sensitive(true);
    headers.insert(AUTHORIZATION, value);
    Ok(string_to_sign)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, AzureSignError> {
    headers.get(name).map_or(Ok(""), |v| {
        v.to_str()
            .map_err(|_| AzureSignError::InvalidHeaderValue(name.to_owned()))
    })
}

fn string_to_sign(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    content_length: u64,
    account: &str,
) -> Result<String, AzureSignError> {
    let mut out = String::with_capacity(256);
    out.push_str(method.as_str());
    out.push('\n');
    for slot in STANDARD_HEADERS {
        match slot {
            Some(name) => out.push_str(header_str(headers, name)?.trim()),
            None if content_length > 0 => out.push_str(&content_length.to_string()),
            None => {}
        }
        out.push('\n');
    }

    // Canonicalized headers: every x-ms-* header, lowercase, sorted.
    let mut names: Vec<&str> = headers
        .keys()
        .map(HeaderName::as_str)
        .filter(|n| n.starts_with("x-ms-"))
        .collect();
    names.sort_unstable();
    names.dedup();
    for name in names {
        out.push_str(name);
        out.push(':');
        for (i, value) in headers.get_all(name).iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let value = value
                .to_str()
                .map_err(|_| AzureSignError::InvalidHeaderValue(name.to_owned()))?;
            push_collapsed(&mut out, value);
        }
        out.push('\n');
    }

    // Canonicalized resource.
    out.push('/');
    out.push_str(account);
    let path = uri.path();
    out.push_str(if path.is_empty() { "/" } else { path });
    let mut params: Vec<(String, Vec<String>)> = Vec::new();
    for pair in uri
        .query()
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
    {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let name = String::from_utf8_lossy(&percent_decode(k)).to_lowercase();
        let value = String::from_utf8_lossy(&percent_decode(v)).into_owned();
        match params.iter_mut().find(|(n, _)| *n == name) {
            Some((_, values)) => values.push(value),
            None => params.push((name, vec![value])),
        }
    }
    params.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, mut values) in params {
        values.sort();
        out.push('\n');
        out.push_str(&name);
        out.push(':');
        out.push_str(&values.join(","));
    }
    Ok(out)
}

fn push_collapsed(out: &mut String, value: &str) {
    let mut first = true;
    for word in value.split([' ', '\t']).filter(|w| !w.is_empty()) {
        if !first {
            out.push(' ');
        }
        out.push_str(word);
        first = false;
    }
}

/// Format `now` as an RFC 1123 HTTP date (`Tue, 14 Nov 2023 22:13:20 GMT`).
///
/// # Errors
/// [`AzureSignError::TimeOutOfRange`] for pre-epoch or year > 9999 times.
pub fn rfc1123(now: SystemTime) -> Result<String, AzureSignError> {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let t = utc_from_system_time(now).map_err(|_| AzureSignError::TimeOutOfRange)?;
    Ok(format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[t.weekday as usize],
        t.day,
        MONTHS[(t.month - 1) as usize],
        t.year,
        t.hour,
        t.minute,
        t.second
    ))
}

/// Remove Shared Key authentication headers (`authorization`, `x-ms-date`, `x-ms-version`)
/// so the request can be re-signed.
pub fn strip_azure_auth_headers(headers: &mut HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(X_MS_DATE);
    headers.remove(X_MS_VERSION);
}

/// Append a SAS token (with or without a leading `?`) to `uri`'s query, merging with any
/// existing query using `&`. An empty SAS returns `uri` unchanged.
///
/// # Errors
/// [`AzureSignError::InvalidSas`] if the SAS contains `#` or the result is not a valid URI.
pub fn apply_sas_token(uri: &Uri, sas: &str) -> Result<Uri, AzureSignError> {
    let sas = sas.trim().trim_start_matches('?');
    if sas.contains('#') {
        return Err(AzureSignError::InvalidSas);
    }
    if sas.is_empty() {
        return Ok(uri.clone());
    }
    let path = if uri.path().is_empty() {
        "/"
    } else {
        uri.path()
    };
    let pq = match uri.query().filter(|q| !q.is_empty()) {
        Some(existing) => format!("{path}?{}&{sas}", existing.trim_end_matches('&')),
        None => format!("{path}?{sas}"),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query =
        Some(PathAndQuery::try_from(pq.as_str()).map_err(|_| AzureSignError::InvalidSas)?);
    Uri::from_parts(parts).map_err(|_| AzureSignError::InvalidSas)
}

#[cfg(test)]
#[path = "azure_tests.rs"]
mod tests;
