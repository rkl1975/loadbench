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
/// * Cross-origin: removes every [`is_sensitive_header_name`] header (`authorization`,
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
        return Ok(RedirectHop::CrossOrigin);
    }
    if let Some(signer) = signer {
        let to_uri: Uri = to
            .as_str()
            .parse()
            .map_err(|_| TransportError::InvalidUri(to.to_string()))?;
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
    let mut current_url = Url::parse(&current_req.uri.to_string())
        .map_err(|_| TransportError::InvalidUri(current_req.uri.to_string()))?;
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
        let next_uri: Uri = next_url
            .as_str()
            .parse()
            .map_err(|_| TransportError::InvalidUri(next_url.to_string()))?;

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
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http::{HeaderMap, Method, StatusCode, Uri};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::safety::{SsrfBlockReason, SsrfError};
    use crate::transport::{DnsMode, DnsResolver, ShutdownController, TransportConfig};

    fn find_header_end(raw: &[u8]) -> Option<usize> {
        raw.windows(4).position(|w| w == b"\r\n\r\n")
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        let body_start = loop {
            if let Some(end) = find_header_end(&raw) {
                break end + 4;
            }
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "connection closed before request headers completed");
            raw.extend_from_slice(&buf[..n]);
            assert!(raw.len() <= 16 * 1024, "test request head exceeded 16 KiB");
        };

        let head = String::from_utf8_lossy(&raw[..body_start]).to_ascii_lowercase();
        let content_length = head
            .lines()
            .skip(1)
            .find_map(|line| {
                line.strip_prefix("content-length:")
                    .and_then(|value| value.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while raw.len() < body_start + content_length {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "connection closed before request body completed");
            raw.extend_from_slice(&buf[..n]);
        }
        String::from_utf8_lossy(&raw[..body_start + content_length]).into_owned()
    }

    async fn run_redirect_method_case(
        status: StatusCode,
        method: Method,
        body: &'static [u8],
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_clone = Arc::clone(&captured);
        let initial_method = method.clone();

        let server = tokio::spawn(async move {
            for hop in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let raw = read_http_request(&mut stream).await;
                if hop == 0 {
                    assert!(
                        raw.starts_with(&format!("{initial_method} /start ")),
                        "{raw}"
                    );
                    let response = format!(
                        "HTTP/1.1 {} {}\r\nConnection: close\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n",
                        status.as_u16(),
                        status.canonical_reason().unwrap()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                } else {
                    captured_clone.lock().unwrap().push(raw);
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
                        )
                        .await
                        .unwrap();
                }
            }
        });

        let dns = Arc::new(DnsResolver::with_static_records(
            DnsMode::Cache,
            HashMap::new(),
        ));
        let pool =
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
        let policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..Default::default()
        };
        let req = TransportRequest {
            method,
            uri: format!("http://127.0.0.1:{}/start", addr.port())
                .parse::<Uri>()
                .unwrap(),
            headers: HeaderMap::new(),
            body: if body.is_empty() {
                RequestBody::Empty
            } else {
                RequestBody::Bytes(bytes::Bytes::from_static(body))
            },
        };
        let resp = execute_with_redirects(&pool, 0, 0, req, None, &policy)
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        server.await.unwrap();

        let mut captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1, "{captured:?}");
        captured.remove(0)
    }

    #[tokio::test]
    async fn redirects_301_and_302_rewrite_post_to_get_and_drop_body() {
        for status in [StatusCode::MOVED_PERMANENTLY, StatusCode::FOUND] {
            let second = run_redirect_method_case(status, Method::POST, b"redirect-body").await;
            assert!(second.starts_with("GET /final "), "{second}");
            assert!(!second.contains("redirect-body"), "{second}");
        }
    }

    #[tokio::test]
    async fn redirect_303_rewrites_non_get_methods_to_get_and_drops_body() {
        let second =
            run_redirect_method_case(StatusCode::SEE_OTHER, Method::PUT, b"redirect-body").await;
        assert!(second.starts_with("GET /final "), "{second}");
        assert!(!second.contains("redirect-body"), "{second}");
    }

    #[tokio::test]
    async fn redirects_307_and_308_preserve_method_and_body() {
        for status in [
            StatusCode::TEMPORARY_REDIRECT,
            StatusCode::PERMANENT_REDIRECT,
        ] {
            let second = run_redirect_method_case(status, Method::POST, b"redirect-body").await;
            assert!(second.starts_with("POST /final "), "{second}");
            assert!(second.ends_with("redirect-body"), "{second}");
        }
    }

    #[tokio::test]
    async fn redirect_to_metadata_is_rejected_before_dialing() {
        // AC3: local mock server returning 302 Location: http://169.254.169.254/latest
        // is rejected by allow_hosts/CIDR checks before dialing.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let dns = Arc::new(DnsResolver::with_static_records(
            DnsMode::Cache,
            HashMap::new(),
        ));
        let shutdown = ShutdownController::new();
        let pool = TransportPool::new(TransportConfig::default(), dns, shutdown).unwrap();

        let policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..Default::default()
        };

        let req = TransportRequest {
            method: Method::GET,
            uri: format!("http://127.0.0.1:{}/start", addr.port())
                .parse::<Uri>()
                .unwrap(),
            headers: HeaderMap::new(),
            body: RequestBody::Empty,
        };

        let err = execute_with_redirects(&pool, 0, 0, req, None, &policy)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            TransportError::Ssrf(SsrfError::BlockedIp {
                reason: SsrfBlockReason::MetadataLinkLocal,
                ..
            })
        ));

        server.abort();
    }

    #[tokio::test]
    async fn redirect_enforces_allow_hosts_and_follows_valid_hop_with_ip_pinning() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_clone = Arc::clone(&target_hits);

        let target_server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = target_listener.accept().await {
                target_hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\narrived")
                    .await;
            }
        });

        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let redir_server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = redir_listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://target.internal:{}/final\r\nContent-Length: 0\r\n\r\n",
                    target_addr.port()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let mut records = HashMap::new();
        records.insert(
            "start.internal".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        records.insert(
            "target.internal".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));
        let shutdown = ShutdownController::new();
        let pool = TransportPool::new(TransportConfig::default(), dns, shutdown).unwrap();

        let policy_allowed = SsrfPolicy {
            allow_hosts: vec!["*.internal".to_owned()],
            allow_loopback: Some(vec![redir_addr.port(), target_addr.port()]),
            ..Default::default()
        };

        let req = TransportRequest {
            method: Method::GET,
            uri: format!("http://start.internal:{}/go", redir_addr.port())
                .parse::<Uri>()
                .unwrap(),
            headers: HeaderMap::new(),
            body: RequestBody::Empty,
        };
        let resp = execute_with_redirects(&pool, 0, 0, req.clone(), None, &policy_allowed)
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body.as_ref(), b"arrived");
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);

        // Now restrict allow_hosts to only start.internal -> redirect hop to target.internal is blocked
        let policy_restricted = SsrfPolicy {
            allow_hosts: vec!["start.internal".to_owned()],
            allow_loopback: Some(vec![redir_addr.port(), target_addr.port()]),
            ..Default::default()
        };
        let err = execute_with_redirects(&pool, 0, 0, req, None, &policy_restricted)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            TransportError::Ssrf(SsrfError::HostNotAllowed { ref host }) if host == "target.internal"
        ));
        // Confirm target was NOT dialed on the blocked redirect
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);

        redir_server.abort();
        target_server.abort();
    }

    const SENSITIVE_REDIRECT_HEADERS: [&str; 12] = [
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "anthropic-api-key",
        "x-goog-api-key",
        "openai-organization",
        "x-amz-security-token",
        "x-amz-date",
        "x-ms-client-principal",
        "x-auth-token",
        "private-token",
    ];

    fn llm_request_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        for name in SENSITIVE_REDIRECT_HEADERS {
            headers.insert(
                http::HeaderName::from_static(name),
                http::HeaderValue::from_static("test-value-not-real"),
            );
        }
        headers.insert(
            http::HeaderName::from_static("content-type"),
            http::HeaderValue::from_static("application/json"),
        );
        headers.insert(
            http::HeaderName::from_static("anthropic-version"),
            http::HeaderValue::from_static("2023-06-01"),
        );
        headers
    }

    #[test]
    fn strip_sensitive_headers_removes_every_sensitive_name_and_keeps_the_rest() {
        let mut headers = llm_request_headers();
        strip_sensitive_headers(&mut headers);
        for name in SENSITIVE_REDIRECT_HEADERS {
            assert!(headers.get(name).is_none(), "{name} must be stripped");
        }
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
        assert_eq!(headers.get("anthropic-version").unwrap(), "2023-06-01");
        assert_eq!(headers.len(), 2);
    }

    /// Spawn a server that records the request head it receives and replies with `response`.
    fn spawn_capture_server(
        listener: TcpListener,
        response: String,
    ) -> (
        tokio::task::JoinHandle<()>,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                seen_clone
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (handle, seen)
    }

    async fn run_redirect_hop(target_host: &str) -> (String, String) {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let (target_server, target_seen) = spawn_capture_server(
            target_listener,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok".to_string(),
        );

        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let location = format!("http://{target_host}:{}/final", target_addr.port());
        let (redir_server, redir_seen) = spawn_capture_server(
            redir_listener,
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nConnection: close\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
            ),
        );

        let mut records = HashMap::new();
        for host in ["start.internal", "target.internal"] {
            records.insert(host.to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }
        let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));
        let pool =
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
        let policy = SsrfPolicy {
            allow_hosts: vec!["*.internal".to_owned()],
            allow_loopback: Some(vec![redir_addr.port(), target_addr.port()]),
            ..Default::default()
        };
        let req = TransportRequest {
            method: Method::POST,
            uri: format!("http://start.internal:{}/v1/chat", redir_addr.port())
                .parse::<Uri>()
                .unwrap(),
            headers: llm_request_headers(),
            body: RequestBody::Empty,
        };
        let resp = execute_with_redirects(&pool, 0, 0, req, None, &policy)
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);

        redir_server.abort();
        target_server.abort();
        let first = redir_seen.lock().unwrap().join("\n");
        let second = target_seen.lock().unwrap().join("\n");
        (first, second)
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_all_sensitive_headers() {
        let (first, second) = run_redirect_hop("target.internal").await;
        for name in SENSITIVE_REDIRECT_HEADERS {
            assert!(
                first.contains(&format!("{name}: test-value-not-real")),
                "origin hop must carry {name}: {first}"
            );
            assert!(
                !second.contains(&format!("{name}:")),
                "{name} leaked across origins: {second}"
            );
        }
        assert!(!second.contains("test-value-not-real"), "{second}");
        assert!(
            second.contains("content-type: application/json"),
            "{second}"
        );
        assert!(second.contains("anthropic-version: 2023-06-01"), "{second}");
    }

    #[tokio::test]
    async fn cross_port_redirect_on_same_host_is_cross_origin_and_strips_headers() {
        // Same host name, different port: still a different origin.
        let (_first, second) = run_redirect_hop("start.internal").await;
        assert!(!second.contains("test-value-not-real"), "{second}");
        assert!(
            second.contains("content-type: application/json"),
            "{second}"
        );
    }

    #[tokio::test]
    async fn same_origin_redirect_keeps_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let resp = if head.starts_with("post /final") {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"
                } else {
                    "HTTP/1.1 307 Temporary Redirect\r\nConnection: close\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                };
                seen_clone.lock().unwrap().push(head);
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let dns = Arc::new(DnsResolver::with_static_records(
            DnsMode::Cache,
            HashMap::new(),
        ));
        let pool =
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
        let policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..Default::default()
        };
        let req = TransportRequest {
            method: Method::POST,
            uri: format!("http://127.0.0.1:{}/start", addr.port())
                .parse::<Uri>()
                .unwrap(),
            headers: llm_request_headers(),
            body: RequestBody::Empty,
        };
        let resp = execute_with_redirects(&pool, 0, 0, req, None, &policy)
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        server.abort();
        let heads = seen.lock().unwrap().clone();
        assert_eq!(heads.len(), 2, "{heads:?}");
        assert!(heads[1].starts_with("post /final"), "{heads:?}");
        assert!(
            heads[1].contains("openai-organization: test-value-not-real"),
            "{heads:?}"
        );
        assert!(
            heads[1].contains("x-api-key: test-value-not-real"),
            "{heads:?}"
        );
    }

    #[tokio::test]
    async fn redirect_blocks_nat64_metadata_target() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://[64:ff9b::169.254.169.254]/latest\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let dns = Arc::new(DnsResolver::with_static_records(
            DnsMode::Cache,
            HashMap::new(),
        ));
        let shutdown = ShutdownController::new();
        let pool = TransportPool::new(TransportConfig::default(), dns, shutdown).unwrap();

        let policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..Default::default()
        };

        let req = TransportRequest {
            method: Method::GET,
            uri: format!("http://127.0.0.1:{}/start", addr.port())
                .parse::<Uri>()
                .unwrap(),
            headers: HeaderMap::new(),
            body: RequestBody::Empty,
        };

        let err = execute_with_redirects(&pool, 0, 0, req, None, &policy)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            TransportError::Ssrf(SsrfError::BlockedIp {
                reason: SsrfBlockReason::MetadataLinkLocal,
                ..
            })
        ));

        server.abort();
    }
}
