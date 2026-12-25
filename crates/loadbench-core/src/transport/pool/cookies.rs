//! Per-VU `cookie_store` cookie jar.

use cookie_store::CookieStore;
use http::header::{COOKIE, SET_COOKIE};
use http::{HeaderMap, HeaderValue};
use url::Url;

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
#[path = "multipart_tests.rs"]
mod tests;
