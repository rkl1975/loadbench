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
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    /// `base64("test-key-not-real")` — a fake, low-entropy key.
    const KEY_B64: &str = "dGVzdC1rZXktbm90LXJlYWw=";

    fn creds() -> AzureSharedKeyCredentials {
        AzureSharedKeyCredentials::new("testaccount", KEY_B64)
    }

    /// 2023-11-14T22:13:20Z (Tuesday).
    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    /// Known-answer test. The string-to-sign below was written by hand from the
    /// Microsoft "Authorize with Shared Key" (Blob, version 2009-09-19+) layout, and the
    /// expected signature was computed independently with Python:
    /// `base64(hmac.new(b"test-key-not-real", sts.encode(), sha256).digest())`.
    #[test]
    fn known_answer_get_with_range_and_query() {
        let mut headers = HeaderMap::new();
        headers.insert("range", HeaderValue::from_static("bytes=0-1023"));
        headers.insert("x-ms-client-request-id", HeaderValue::from_static("req-1"));
        let uri: Uri =
            "https://testaccount.blob.core.windows.net/container/blob.bin?timeout=30&Comp=metadata"
                .parse()
                .unwrap();
        let sts = shared_key_string_to_sign_and_sign(
            &Method::GET,
            &uri,
            &mut headers,
            0,
            &creds(),
            now(),
        )
        .unwrap();
        let expected = "GET\n\n\n\n\n\n\n\n\n\n\nbytes=0-1023\n\
                        x-ms-client-request-id:req-1\n\
                        x-ms-date:Tue, 14 Nov 2023 22:13:20 GMT\n\
                        x-ms-version:2021-08-06\n\
                        /testaccount/container/blob.bin\n\
                        comp:metadata\n\
                        timeout:30";
        assert_eq!(sts, expected);
        assert_eq!(
            headers.get(AUTHORIZATION).unwrap(),
            "SharedKey testaccount:rWo+OtrRGOdTJp6gC83CJyOmdpFc6U/vMOzgcPxEYeQ="
        );
        assert!(headers.get(AUTHORIZATION).unwrap().is_sensitive());
        assert_eq!(
            headers.get(X_MS_DATE).unwrap(),
            "Tue, 14 Nov 2023 22:13:20 GMT"
        );
        assert_eq!(headers.get(X_MS_VERSION).unwrap(), AZURE_STORAGE_VERSION);
    }

    /// Second known answer (PUT with body): Content-Length and Content-Type populated.
    #[test]
    fn known_answer_put_with_content_length() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        headers.insert("x-ms-blob-type", HeaderValue::from_static("BlockBlob"));
        let uri: Uri = "https://testaccount.blob.core.windows.net/container/hello.txt"
            .parse()
            .unwrap();
        let sts = shared_key_string_to_sign_and_sign(
            &Method::PUT,
            &uri,
            &mut headers,
            11,
            &creds(),
            now(),
        )
        .unwrap();
        assert_eq!(
            sts,
            "PUT\n\n\n11\n\ntext/plain\n\n\n\n\n\n\n\
             x-ms-blob-type:BlockBlob\n\
             x-ms-date:Tue, 14 Nov 2023 22:13:20 GMT\n\
             x-ms-version:2021-08-06\n\
             /testaccount/container/hello.txt"
        );
        assert_eq!(
            headers.get(AUTHORIZATION).unwrap(),
            "SharedKey testaccount:NrkcoNrd5lN10ZnRyHfIpDa2BvpFpb0MM9yN82kq0gY="
        );
    }

    #[test]
    fn range_changes_the_signature() {
        let uri: Uri = "https://testaccount.blob.core.windows.net/c/b"
            .parse()
            .unwrap();
        let mut a = HeaderMap::new();
        a.insert("range", HeaderValue::from_static("bytes=0-99"));
        let mut b = HeaderMap::new();
        b.insert("range", HeaderValue::from_static("bytes=100-199"));
        let sts_a =
            shared_key_string_to_sign_and_sign(&Method::GET, &uri, &mut a, 0, &creds(), now())
                .unwrap();
        sign_shared_key(&Method::GET, &uri, &mut b, 0, &creds(), now()).unwrap();
        assert!(sts_a.contains("\nbytes=0-99\n"));
        assert_ne!(a.get(AUTHORIZATION), b.get(AUTHORIZATION));
    }

    #[test]
    fn existing_date_and_version_are_kept_and_multi_valued_query_sorted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            X_MS_DATE,
            HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
        );
        headers.insert(X_MS_VERSION, HeaderValue::from_static("2020-10-02"));
        let uri: Uri = "https://testaccount.blob.core.windows.net/c?restype=container&comp=list&include=snapshots&include=metadata"
            .parse()
            .unwrap();
        let sts = shared_key_string_to_sign_and_sign(
            &Method::GET,
            &uri,
            &mut headers,
            0,
            &creds(),
            now(),
        )
        .unwrap();
        assert!(sts.ends_with(
            "x-ms-date:Mon, 01 Jan 2024 00:00:00 GMT\nx-ms-version:2020-10-02\n\
             /testaccount/c\ncomp:list\ninclude:metadata,snapshots\nrestype:container"
        ));
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        let uri: Uri = "https://a.example.com/c/b".parse().unwrap();
        let mut headers = HeaderMap::new();
        let bad_key = AzureSharedKeyCredentials::new("testaccount", "not base64!!");
        assert_eq!(
            sign_shared_key(&Method::GET, &uri, &mut headers, 0, &bad_key, now()),
            Err(AzureSignError::InvalidKey)
        );
        let bad_account = AzureSharedKeyCredentials::new("Test/Account", KEY_B64);
        assert_eq!(
            sign_shared_key(&Method::GET, &uri, &mut headers, 0, &bad_account, now()),
            Err(AzureSignError::InvalidAccount)
        );
        assert_eq!(
            sign_shared_key(
                &Method::GET,
                &uri,
                &mut headers,
                0,
                &creds(),
                UNIX_EPOCH - Duration::from_secs(1)
            ),
            Err(AzureSignError::TimeOutOfRange)
        );
    }

    #[test]
    fn strip_removes_only_auth_headers() {
        let uri: Uri = "https://testaccount.blob.core.windows.net/c/b"
            .parse()
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("range", HeaderValue::from_static("bytes=0-1"));
        sign_shared_key(&Method::GET, &uri, &mut headers, 0, &creds(), now()).unwrap();
        assert_eq!(headers.len(), 4);
        strip_azure_auth_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("range"));
    }

    #[test]
    fn sas_is_appended_and_merged() {
        let plain: Uri = "https://acct.blob.core.windows.net/c/b".parse().unwrap();
        assert_eq!(
            apply_sas_token(&plain, "?sv=2021-08-06&sig=abc%2B")
                .unwrap()
                .to_string(),
            "https://acct.blob.core.windows.net/c/b?sv=2021-08-06&sig=abc%2B"
        );
        let with_query: Uri = "https://acct.blob.core.windows.net/c/b?timeout=5"
            .parse()
            .unwrap();
        assert_eq!(
            apply_sas_token(&with_query, "sv=2021-08-06&sig=x")
                .unwrap()
                .to_string(),
            "https://acct.blob.core.windows.net/c/b?timeout=5&sv=2021-08-06&sig=x"
        );
        assert_eq!(apply_sas_token(&with_query, "?").unwrap(), with_query);
        let root: Uri = "https://acct.blob.core.windows.net".parse().unwrap();
        assert_eq!(
            apply_sas_token(&root, "sig=x").unwrap().to_string(),
            "https://acct.blob.core.windows.net/?sig=x"
        );
        assert_eq!(
            apply_sas_token(&plain, "sig=x#frag"),
            Err(AzureSignError::InvalidSas)
        );
        assert_eq!(
            apply_sas_token(&plain, "sig=a b"),
            Err(AzureSignError::InvalidSas)
        );
    }

    #[test]
    fn rfc1123_formatting() {
        assert_eq!(rfc1123(now()).unwrap(), "Tue, 14 Nov 2023 22:13:20 GMT");
        assert_eq!(
            rfc1123(UNIX_EPOCH).unwrap(),
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );
    }

    #[test]
    fn debug_redacts_key_and_zeroize_clears_it() {
        let mut c = creds();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains(KEY_B64));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("testaccount"));
        c.zeroize();
        assert!(c.key_b64.is_empty());
    }
}
