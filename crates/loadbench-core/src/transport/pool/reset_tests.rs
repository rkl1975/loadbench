use std::sync::Arc;

use http::header::{COOKIE, SET_COOKIE};
use http::{HeaderMap, HeaderValue};
use tokio::sync::Mutex;
use url::Url;

use super::client::PoolKey;
use super::*;
use crate::transport::dns::{DnsMode, DnsResolver};

#[test]
fn cookie_jar_clear_drops_all_cookies() {
    let jar = VuCookieJar::new();
    let url = Url::parse("https://api.example.com/x").unwrap();
    let mut resp = HeaderMap::new();
    resp.append(SET_COOKIE, HeaderValue::from_static("sid=abc123; Path=/"));
    jar.store_response_cookies(&url, &resp);
    let mut req = HeaderMap::new();
    jar.apply_request_cookies(&url, &mut req);
    assert!(req.contains_key(COOKIE));

    jar.clear();
    let mut req = HeaderMap::new();
    jar.apply_request_cookies(&url, &mut req);
    assert!(!req.contains_key(COOKIE));
}

#[tokio::test]
async fn transport_pool_clear_drops_slots_and_tls_configs() {
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let pool =
        TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
    pool.tls_config_for_origin("api.example.com", 443).unwrap();
    pool.pool.lock().await.insert(
        PoolKey::Pooled {
            slot: 0,
            scheme: "https".to_string(),
            authority: "api.example.com:443".to_string(),
        },
        Arc::new(Mutex::new(None)),
    );
    assert_eq!(pool.open_connections(), 1);

    assert_eq!(pool.clear().await, 1);
    assert_eq!(pool.open_connections(), 0);
    assert!(pool.origin_tls_configs.read().unwrap().is_empty());
    assert_eq!(pool.clear().await, 0);
}
