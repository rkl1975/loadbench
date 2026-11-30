//! Per-hop HTTP 3xx redirect following with SSRF validation and IP pinning.

use http::header::{AUTHORIZATION, COOKIE, LOCATION};
use http::{Method, StatusCode, Uri};
use url::Url;

use super::pool::{
    RequestBody, TransportError, TransportPool, TransportRequest, TransportResponse, VuCookieJar,
};
use crate::safety::SsrfPolicy;

/// Execute `req` on `pool`, following HTTP 3xx redirects up to `policy.max_redirects`.
///
/// Every hop is validated against `policy` (`allow_hosts`, scheme, canonical CIDR checks,
/// and IP pinning) before dialing.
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
    loop {
        let resp = pool
            .execute_with_policy(vu_id, slot, current_req.clone(), cookies, Some(policy))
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

        let cross_origin = is_cross_origin(&current_url, &next_url);
        let mut next_headers = current_req.headers.clone();
        if cross_origin {
            next_headers.remove(AUTHORIZATION);
            next_headers.remove(COOKIE);
        }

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

        current_url = next_url;
        current_req = TransportRequest {
            method: next_method,
            uri: next_uri,
            headers: next_headers,
            body: next_body,
        };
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
