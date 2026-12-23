//! Multipart form encoding and per-VU `cookie_store` cookie jars.

use bytes::{BufMut, Bytes, BytesMut};
use cookie_store::CookieStore;
use http::header::{COOKIE, SET_COOKIE};
use http::{HeaderMap, HeaderValue};
use url::Url;

/// A single part in a `multipart/form-data` request body.
#[derive(Debug, Clone)]
pub struct MultipartPart {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub data: Bytes,
}

/// A `multipart/form-data` request body builder.
#[derive(Debug, Clone)]
pub struct MultipartForm {
    pub boundary: String,
    pub parts: Vec<MultipartPart>,
}

impl MultipartForm {
    /// Create a new multipart form with a deterministic or unique boundary.
    pub fn new(boundary: impl Into<String>) -> Self {
        Self {
            boundary: boundary.into(),
            parts: Vec::new(),
        }
    }

    /// Add a text field part.
    pub fn text(mut self, name: impl Into<String>, value: impl Into<Bytes>) -> Self {
        self.parts.push(MultipartPart {
            name: name.into(),
            filename: None,
            content_type: None,
            data: value.into(),
        });
        self
    }

    /// Add a binary/file part.
    pub fn file(
        mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: Option<String>,
        data: impl Into<Bytes>,
    ) -> Self {
        self.parts.push(MultipartPart {
            name: name.into(),
            filename: Some(filename.into()),
            content_type,
            data: data.into(),
        });
        self
    }

    /// Encode the multipart body and return `(content_type_header, body_bytes)`.
    pub fn encode(&self) -> (String, Bytes) {
        let mut buf = BytesMut::new();
        for part in &self.parts {
            buf.put_slice(b"--");
            buf.put_slice(self.boundary.as_bytes());
            buf.put_slice(b"\r\nContent-Disposition: form-data; name=\"");
            buf.put_slice(part.name.as_bytes());
            buf.put_slice(b"\"");
            if let Some(filename) = &part.filename {
                buf.put_slice(b"; filename=\"");
                buf.put_slice(filename.as_bytes());
                buf.put_slice(b"\"");
            }
            buf.put_slice(b"\r\n");
            if let Some(ct) = &part.content_type {
                buf.put_slice(b"Content-Type: ");
                buf.put_slice(ct.as_bytes());
                buf.put_slice(b"\r\n");
            }
            buf.put_slice(b"\r\n");
            buf.put_slice(&part.data);
            buf.put_slice(b"\r\n");
        }
        buf.put_slice(b"--");
        buf.put_slice(self.boundary.as_bytes());
        buf.put_slice(b"--\r\n");

        let content_type = format!("multipart/form-data; boundary={}", self.boundary);
        (content_type, buf.freeze())
    }
}

/// Per-VU cookie jar backed by `cookie_store::CookieStore`.
#[derive(Debug, Default)]
pub struct VuCookieJar {
    store: std::sync::Mutex<CookieStore>,
}

impl VuCookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop every stored cookie (warm-pool worker reset, M8 #176).
    pub fn clear(&self) {
        self.store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub(super) fn apply_request_cookies(&self, url: &Url, headers: &mut HeaderMap) {
        if headers.contains_key(COOKIE) {
            return;
        }
        let guard = self.store.lock().expect("cookie store lock poisoned");
        let cookie_header: String = guard
            .get_request_values(url)
            .map(|(name, val)| format!("{name}={val}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookie_header.is_empty()
            && let Ok(val) = HeaderValue::from_str(&cookie_header)
        {
            headers.insert(COOKIE, val);
        }
    }

    pub(super) fn store_response_cookies(&self, url: &Url, headers: &HeaderMap) {
        let mut guard = self.store.lock().expect("cookie store lock poisoned");
        for val in headers.get_all(SET_COOKIE) {
            if let Ok(s) = val.to_str() {
                let _ = guard.parse(s, url);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jar_with_host_and_secure_cookies() -> VuCookieJar {
        let jar = VuCookieJar::new();
        let url = Url::parse("https://api.example.com/login").unwrap();
        let mut response = HeaderMap::new();
        response.append(
            SET_COOKIE,
            HeaderValue::from_static("sid=host-cookie-value; Path=/"),
        );
        response.append(
            SET_COOKIE,
            HeaderValue::from_static("secureonly=secure-cookie-value; Path=/; Secure"),
        );
        jar.store_response_cookies(&url, &response);
        jar
    }

    fn applied_cookie_header(jar: &VuCookieJar, url: &str) -> Option<String> {
        let mut headers = HeaderMap::new();
        jar.apply_request_cookies(&Url::parse(url).unwrap(), &mut headers);
        headers.get(COOKIE).map(|v| v.to_str().unwrap().to_string())
    }

    #[test]
    fn cookies_stay_host_only_and_secure_cookies_require_https() {
        let jar = jar_with_host_and_secure_cookies();

        for url in [
            "https://unrelated.example.com/",
            "https://sub.api.example.com/",
        ] {
            assert_eq!(
                applied_cookie_header(&jar, url),
                None,
                "stored cookie must not leak to {url}"
            );
        }

        let https = applied_cookie_header(&jar, "https://api.example.com/dashboard").unwrap();
        assert!(https.contains("sid=host-cookie-value"), "{https}");
        assert!(https.contains("secureonly=secure-cookie-value"), "{https}");

        let http = applied_cookie_header(&jar, "http://api.example.com/dashboard").unwrap();
        assert!(http.contains("sid=host-cookie-value"), "{http}");
        assert!(
            !http.contains("secureonly=secure-cookie-value"),
            "Secure cookie must not be sent over http: {http}"
        );
    }

    #[test]
    fn explicit_cookie_header_is_not_overwritten_by_stored_cookies() {
        let jar = jar_with_host_and_secure_cookies();
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, HeaderValue::from_static("manual=explicit-value"));

        jar.apply_request_cookies(
            &Url::parse("https://api.example.com/dashboard").unwrap(),
            &mut headers,
        );

        assert_eq!(
            headers.get(COOKIE).unwrap().to_str().unwrap(),
            "manual=explicit-value"
        );
    }
}
