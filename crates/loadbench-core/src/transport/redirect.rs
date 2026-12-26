//! Per-hop HTTP 3xx redirect following with SSRF validation and IP pinning.

use http::header::LOCATION;
use http::{HeaderMap, Method, StatusCode, Uri};
use url::Url;

use super::pool::{
    MultipartForm, RequestBody, TransportError, TransportPool, TransportRequest, TransportResponse,
    VuCookieJar,
};
use super::sigv4::strip_sigv4_headers;
use super::transport_auth::SigV4RequestSigner;
use crate::safety::{SsrfPolicy, is_sensitive_header_name};

/// How a redirect hop relates to the previous request's origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectHop {
    /// Same scheme, host and port: credentials are kept (SigV4 is stripped and re-signed).
    SameOrigin,
    /// Different origin: every sensitive header was stripped; the hop must not be signed.
    CrossOrigin,
}

/// Prepare `headers` for the redirect hop `from -> to` (shared by
/// [`execute_with_redirects`] and object-store range readers).
///
/// * Cross-origin: removes `Host` and every [`is_sensitive_header_name`] header (`authorization`,
///   `cookie`, `x-amz-*`, `x-ms-*`, provider API keys, ...). Callers must not sign the hop.
/// * Same-origin with `signer`: strips prior SigV4 headers ([`strip_sigv4_headers`]) and
///   re-signs against `to` with `method` / `body` (payload SHA-256). An existing `Host`
///   header is kept (same origin), otherwise it is derived from `to`'s authority.
/// * Same-origin without `signer`: headers are left untouched.
///
/// # Errors
/// [`TransportError::InvalidUri`] when `to` is not a valid URI, or
/// [`TransportError::RequestSigning`] when credentials / signing fail.
pub async fn prepare_redirect_hop(
    headers: &mut HeaderMap,
    method: &Method,
    from: &Url,
    to: &Url,
    body: &[u8],
    signer: Option<&SigV4RequestSigner>,
) -> Result<RedirectHop, TransportError> {
    if is_cross_origin(from, to) {
        strip_sensitive_headers(headers);
        headers.remove(http::header::HOST);
        return Ok(RedirectHop::CrossOrigin);
    }
    if let Some(signer) = signer {
        let to_uri: Uri = to.as_str().parse().map_err(|_| {
            TransportError::InvalidUri(crate::safety::Redactor::new().scrub_url(to.as_str()))
        })?;
        strip_sigv4_headers(headers);
        signer.sign(method, &to_uri, headers, body).await?;
    }
    Ok(RedirectHop::SameOrigin)
}

fn body_bytes(body: &RequestBody) -> bytes::Bytes {
    match body {
        RequestBody::Empty => bytes::Bytes::new(),
        RequestBody::Bytes(b) => b.clone(),
        RequestBody::Multipart(form) => MultipartForm::encode(form).1,
    }
}

/// Execute `req` on `pool`, following HTTP 3xx redirects up to `policy.max_redirects`.
///
/// Every hop is validated against `policy` (`allow_hosts`, scheme, canonical CIDR checks,
/// and IP pinning) before dialing.
///
/// When the pool has a request signer (AWS SigV4), same-origin hops are stripped and
/// re-signed against the new URI ([`prepare_redirect_hop`]); once a hop leaves the original
/// origin, sensitive headers are stripped and no further hop is signed.
pub async fn execute_with_redirects(
    pool: &TransportPool,
    vu_id: u64,
    slot: usize,
    req: TransportRequest,
    cookies: Option<&VuCookieJar>,
    policy: &SsrfPolicy,
) -> Result<TransportResponse, TransportError> {
    let mut current_req = req;
    let mut current_url = Url::parse(&current_req.uri.to_string()).map_err(|_| {
        TransportError::InvalidUri(
            crate::safety::Redactor::new().scrub_url(&current_req.uri.to_string()),
        )
    })?;
    policy.validate_url_pre_dns(&current_url)?;

    let mut hop = 0usize;
    let mut sign = true;
    loop {
        let resp = pool
            .execute_hop(
                vu_id,
                slot,
                current_req.clone(),
                cookies,
                Some(policy),
                sign,
            )
            .await?;

        if !is_redirect_status(resp.status) {
            return Ok(resp);
        }

        let Some(location_hdr) = resp.headers.get(LOCATION) else {
            return Ok(resp);
        };
        let location = location_hdr
            .to_str()
            .map_err(|e| TransportError::Http(format!("invalid redirect Location header: {e}")))?;

        hop += 1;
        let next_url = policy.validate_redirect_url(&current_url, location, hop)?;
        let next_uri: Uri = next_url.as_str().parse().map_err(|_| {
            TransportError::InvalidUri(crate::safety::Redactor::new().scrub_url(next_url.as_str()))
        })?;

        let (next_method, next_body) = match resp.status {
            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND
                if current_req.method == Method::POST =>
            {
                (Method::GET, RequestBody::Empty)
            }
            StatusCode::SEE_OTHER
                if current_req.method != Method::GET && current_req.method != Method::HEAD =>
            {
                (Method::GET, RequestBody::Empty)
            }
            _ => (current_req.method.clone(), current_req.body.clone()),
        };

        let mut next_headers = current_req.headers.clone();
        let signer = pool.request_signer().filter(|_| sign).map(AsRef::as_ref);
        let next_body_bytes = body_bytes(&next_body);
        let hop_kind = prepare_redirect_hop(
            &mut next_headers,
            &next_method,
            &current_url,
            &next_url,
            &next_body_bytes,
            signer,
        )
        .await?;
        if hop_kind == RedirectHop::CrossOrigin {
            sign = false;
        }

        current_url = next_url;
        current_req = TransportRequest {
            method: next_method,
            uri: next_uri,
            headers: next_headers,
            body: next_body,
        };
    }
}

/// Remove every credential-bearing header before a cross-origin redirect hop.
///
/// Uses [`is_sensitive_header_name`], so `authorization`, `proxy-authorization`, `cookie`,
/// LLM provider keys (`x-api-key`, `anthropic-api-key`, `x-goog-api-key`,
/// `openai-organization`) and the `x-amz-*` / `x-ms-*` families never reach another origin.
fn strip_sensitive_headers(headers: &mut HeaderMap) {
    let sensitive: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| is_sensitive_header_name(name.as_str()))
        .cloned()
        .collect();
    for name in sensitive {
        headers.remove(name);
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn is_cross_origin(a: &Url, b: &Url) -> bool {
    a.scheme() != b.scheme()
        || a.host_str() != b.host_str()
        || a.port_or_known_default() != b.port_or_known_default()
}

#[cfg(test)]
#[path = "redirect_tests.rs"]
mod tests;
