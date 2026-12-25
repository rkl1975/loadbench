use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::*;
use crate::safety::jwt::tests::{b64, ec_key, ed_key, rsa_key};
use crate::safety::jwt::{Jwk, JwkSet, sign_jwt};
use crate::transport::TlsOptions;

const ISS: &str = "https://idp.example.com/realms/lb";
const AUD: &str = "loadbench-ui";
const NOW: u64 = 1_700_000_000;

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW)
}

fn cfg() -> OidcConfig {
    OidcConfig::new(ISS, "https://keys.example.com/jwks.json", AUD)
}

fn claims_with(patch: Value) -> Value {
    let mut base = json!({
        "iss": ISS,
        "aud": AUD,
        "sub": "alice",
        "exp": NOW + 300,
        "iat": NOW,
        "roles": ["viewer"],
    });
    for (k, v) in patch.as_object().unwrap() {
        if v.is_null() {
            base.as_object_mut().unwrap().remove(k);
        } else {
            base[k] = v.clone();
        }
    }
    base
}

#[test]
fn config_defaults_and_leeway_clamp() {
    let c = cfg();
    assert_eq!(c.role_claim, "roles");
    assert_eq!(c.leeway, Duration::from_secs(60));
    let c = c.with_leeway(Duration::from_secs(600));
    assert_eq!(c.leeway, Duration::from_secs(60));
    let mut raw = cfg();
    raw.leeway = Duration::from_secs(3600);
    assert_eq!(raw.effective_leeway(), Duration::from_secs(60));
    assert_eq!(
        cfg().idp_hosts().unwrap(),
        vec![
            "idp.example.com".to_string(),
            "keys.example.com".to_string()
        ]
    );
    assert!(OidcConfig::new("not a url", "x", "a").idp_hosts().is_err());
}

#[test]
fn role_parse_and_ordering() {
    assert_eq!(Role::parse(" ADMIN "), Some(Role::Admin));
    assert_eq!(Role::parse("Operator"), Some(Role::Operator));
    assert_eq!(Role::parse("viewer"), Some(Role::Viewer));
    assert_eq!(Role::parse("root"), None);
    assert!(Role::Viewer < Role::Operator && Role::Operator < Role::Admin);
}

#[test]
fn role_extraction_string_array_nested_and_highest_wins() {
    assert_eq!(
        extract_role(&json!({"roles": "Operator"}), "roles"),
        Some(Role::Operator)
    );
    assert_eq!(
        extract_role(
            &json!({"roles": ["viewer", "unknown", "admin", "operator"]}),
            "roles"
        ),
        Some(Role::Admin)
    );
    assert_eq!(
        extract_role(
            &json!({"realm_access": {"roles": ["offline_access", "operator"]}}),
            "realm_access.roles"
        ),
        Some(Role::Operator)
    );
    assert_eq!(
        extract_role(
            &json!({"https://example.com/roles": ["admin"]}),
            "https://example.com/roles"
        ),
        Some(Role::Admin)
    );
    assert_eq!(extract_role(&json!({"roles": ["nope"]}), "roles"), None);
    assert_eq!(extract_role(&json!({"roles": 3}), "roles"), None);
    assert_eq!(extract_role(&json!({}), "a.b.c"), None);
}

#[test]
fn valid_claims_produce_identity() {
    let id = validate_claims(&claims_with(json!({})), &cfg(), now()).unwrap();
    assert_eq!(
        id,
        VerifiedIdentity {
            subject: "alice".to_string(),
            role: Role::Viewer
        }
    );
}

#[test]
fn exp_is_mandatory_and_leeway_bounded() {
    let err = validate_claims(&claims_with(json!({"exp": null})), &cfg(), now()).unwrap_err();
    assert!(matches!(err, OidcError::Unauthenticated(_)));
    assert_eq!(err.http_status(), 401);

    // Expired 30s ago: within 60s leeway.
    assert!(validate_claims(&claims_with(json!({"exp": NOW - 30})), &cfg(), now()).is_ok());
    // Expired exactly 60s ago: still within leeway.
    assert!(validate_claims(&claims_with(json!({"exp": NOW - 60})), &cfg(), now()).is_ok());
    // Expired 61s ago: rejected.
    assert!(matches!(
        validate_claims(&claims_with(json!({"exp": NOW - 61})), &cfg(), now()),
        Err(OidcError::Unauthenticated(_))
    ));
    // Configured leeway larger than 60s is clamped.
    let mut wide = cfg();
    wide.leeway = Duration::from_secs(3600);
    assert!(validate_claims(&claims_with(json!({"exp": NOW - 120})), &wide, now()).is_err());
    // Non-numeric exp.
    assert!(validate_claims(&claims_with(json!({"exp": "soon"})), &cfg(), now()).is_err());
}

#[test]
fn nbf_in_future_rejected() {
    assert!(validate_claims(&claims_with(json!({"nbf": NOW + 30})), &cfg(), now()).is_ok());
    assert!(matches!(
        validate_claims(&claims_with(json!({"nbf": NOW + 120})), &cfg(), now()),
        Err(OidcError::Unauthenticated(_))
    ));
}

#[test]
fn wrong_iss_and_aud_rejected_aud_array_accepted() {
    for patch in [
        json!({"iss": "https://evil.example.com"}),
        json!({"iss": null}),
        json!({"aud": "other"}),
        json!({"aud": ["other", "x"]}),
        json!({"aud": null}),
        json!({"aud": 7}),
        json!({"sub": null}),
        json!({"sub": ""}),
    ] {
        assert!(
            matches!(
                validate_claims(&claims_with(patch.clone()), &cfg(), now()),
                Err(OidcError::Unauthenticated(_))
            ),
            "{patch}"
        );
    }
    assert!(validate_claims(&claims_with(json!({"aud": ["other", AUD]})), &cfg(), now()).is_ok());
}

#[test]
fn missing_role_is_forbidden_not_unauthenticated() {
    let err = validate_claims(&claims_with(json!({"roles": null})), &cfg(), now()).unwrap_err();
    assert!(matches!(err, OidcError::Forbidden(_)));
    assert_eq!(err.http_status(), 403);
    let err =
        validate_claims(&claims_with(json!({"roles": ["guest"]})), &cfg(), now()).unwrap_err();
    assert!(matches!(err, OidcError::Forbidden(_)));
    let nested = cfg().with_role_claim("realm_access.roles");
    let id = validate_claims(
        &claims_with(json!({"roles": null, "realm_access": {"roles": ["admin"]}})),
        &nested,
        now(),
    )
    .unwrap();
    assert_eq!(id.role, Role::Admin);
}

fn jwks_body(keys: Vec<Jwk>) -> Vec<u8> {
    serde_json::to_vec(&JwkSet { keys }).unwrap()
}

fn counting_fetch(
    counter: &Arc<AtomicUsize>,
    body: Vec<u8>,
) -> impl FnOnce() -> std::future::Ready<Result<Vec<u8>, String>> {
    let counter = Arc::clone(counter);
    move || {
        counter.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(body))
    }
}

#[tokio::test]
async fn verify_end_to_end_all_algs() {
    for key in [rsa_key(), ec_key(), ed_key()] {
        let cache = JwksCache::default();
        let fetches = Arc::new(AtomicUsize::new(0));
        let body = jwks_body(vec![key.public_jwk(Some("k1"))]);
        let token = sign_jwt(Some("k1"), &claims_with(json!({"roles": "admin"})), &key).unwrap();
        let id = cache
            .verify_and_authorize(
                &token,
                &cfg(),
                now(),
                counting_fetch(&fetches, body.clone()),
            )
            .await
            .unwrap();
        assert_eq!(id.role, Role::Admin);
        // Cached: no second fetch.
        cache
            .verify_and_authorize(&token, &cfg(), now(), counting_fetch(&fetches, body))
            .await
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn unknown_kid_refreshes_once_then_cooldown_blocks_refetch() {
    let old = ed_key();
    let rotated = ed_key();
    let cache = JwksCache::new(Duration::from_secs(1));
    assert_eq!(cache.cooldown(), MIN_JWKS_REFRESH_COOLDOWN);
    let fetches = Arc::new(AtomicUsize::new(0));

    let t_old = sign_jwt(Some("old"), &claims_with(json!({})), &old).unwrap();
    cache
        .verify(
            &t_old,
            counting_fetch(&fetches, jwks_body(vec![old.public_jwk(Some("old"))])),
        )
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Unknown kid within cooldown: no fetch, rejected.
    let t_new = sign_jwt(Some("new"), &claims_with(json!({})), &rotated).unwrap();
    let both = jwks_body(vec![
        old.public_jwk(Some("old")),
        rotated.public_jwk(Some("new")),
    ]);
    let err = cache
        .verify(&t_new, counting_fetch(&fetches, both.clone()))
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Unauthenticated(_)));
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn unknown_kid_triggers_exactly_one_refresh_after_cooldown() {
    let old = ed_key();
    let rotated = ed_key();
    let cache = JwksCache::new_unclamped_for_tests(Duration::from_secs(5));
    let fetches = Arc::new(AtomicUsize::new(0));
    let t_old = sign_jwt(Some("old"), &claims_with(json!({})), &old).unwrap();
    cache
        .verify(
            &t_old,
            counting_fetch(&fetches, jwks_body(vec![old.public_jwk(Some("old"))])),
        )
        .await
        .unwrap();

    tokio::time::advance(Duration::from_secs(6)).await;
    let both = jwks_body(vec![
        old.public_jwk(Some("old")),
        rotated.public_jwk(Some("new")),
    ]);
    let t_new = sign_jwt(Some("new"), &claims_with(json!({})), &rotated).unwrap();
    cache
        .verify(&t_new, counting_fetch(&fetches, both.clone()))
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
    assert_eq!(cache.key_count().await, 2);

    // A still-unknown kid right after the refresh is blocked by the cooldown.
    let t_ghost = sign_jwt(Some("ghost"), &claims_with(json!({})), &ed_key()).unwrap();
    assert!(
        cache
            .verify(&t_ghost, counting_fetch(&fetches, both.clone()))
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // After the cooldown, exactly one more fetch; the kid is still unknown → rejected.
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(
        cache
            .verify(&t_ghost, counting_fetch(&fetches, both))
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn oversized_jwks_rejected() {
    let key = ed_key();
    let mut body = jwks_body(vec![key.public_jwk(Some("k"))]);
    body.pop(); // drop closing brace, then pad with whitespace beyond the cap
    body.resize(MAX_JWKS_BYTES, b' ');
    body.push(b'}');
    assert!(body.len() > MAX_JWKS_BYTES);
    let token = sign_jwt(Some("k"), &claims_with(json!({})), &key).unwrap();
    let fetches = Arc::new(AtomicUsize::new(0));
    let err = JwksCache::default()
        .verify(&token, counting_fetch(&fetches, body))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("exceeds"), "{err}");
}

#[tokio::test]
async fn jwks_at_cap_accepted_and_fetch_errors_surface() {
    let key = ed_key();
    let mut body = jwks_body(vec![key.public_jwk(Some("k"))]);
    body.pop();
    body.resize(MAX_JWKS_BYTES - 1, b' ');
    body.push(b'}');
    assert_eq!(body.len(), MAX_JWKS_BYTES);
    let token = sign_jwt(Some("k"), &claims_with(json!({})), &key).unwrap();
    let fetches = Arc::new(AtomicUsize::new(0));
    assert!(
        JwksCache::default()
            .verify(&token, counting_fetch(&fetches, body))
            .await
            .is_ok()
    );

    let err = JwksCache::default()
        .verify(&token, || {
            std::future::ready(Err::<Vec<u8>, String>("connection refused".to_string()))
        })
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Unauthenticated(_)));
}

#[tokio::test]
async fn token_without_kid_requires_exactly_one_compatible_key() {
    let a = ed_key();
    let b = ed_key();
    let rsa = rsa_key();
    let token = sign_jwt(None, &claims_with(json!({})), &a).unwrap();
    let fetches = Arc::new(AtomicUsize::new(0));

    // One EdDSA key + one RSA key: exactly one compatible → accepted.
    let cache = JwksCache::default();
    let body = jwks_body(vec![a.public_jwk(Some("a")), rsa.public_jwk(Some("r"))]);
    assert!(
        cache
            .verify(&token, counting_fetch(&fetches, body))
            .await
            .is_ok()
    );

    // Two EdDSA keys: ambiguous → rejected.
    let cache = JwksCache::default();
    let body = jwks_body(vec![a.public_jwk(Some("a")), b.public_jwk(Some("b"))]);
    assert!(
        cache
            .verify(&token, counting_fetch(&fetches, body))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn bad_tokens_rejected_without_echo() {
    let key = rsa_key();
    let cache = JwksCache::default();
    let fetches = Arc::new(AtomicUsize::new(0));
    let body = jwks_body(vec![key.public_jwk(Some("k"))]);

    let none = format!(
        "{}.{}.",
        b64(&json!({"alg": "none", "kid": "k"})),
        b64(&claims_with(json!({})))
    );
    let err = cache
        .verify(&none, counting_fetch(&fetches, body.clone()))
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Unauthenticated(_)));
    assert!(!err.to_string().contains(&none));
    // Rejected before any fetch.
    assert_eq!(fetches.load(Ordering::SeqCst), 0);

    // Expired token with valid signature: 401.
    let expired = sign_jwt(Some("k"), &claims_with(json!({"exp": NOW - 61})), &key).unwrap();
    let err = cache
        .verify_and_authorize(
            &expired,
            &cfg(),
            now(),
            counting_fetch(&fetches, body.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.http_status(), 401);
    assert!(!err.to_string().contains(&expired));

    // Valid but role-less: 403.
    let no_role = sign_jwt(Some("k"), &claims_with(json!({"roles": null})), &key).unwrap();
    let err = cache
        .verify_and_authorize(&no_role, &cfg(), now(), counting_fetch(&fetches, body))
        .await
        .unwrap_err();
    assert_eq!(err.http_status(), 403);
}

#[test]
fn jwks_cache_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<JwksCache>();
}

#[test]
fn validate_oidc_config_accepts_https_and_loopback_and_rejects_invalid() {
    for ok in [
        OidcConfig::new(
            "https://idp.example.com",
            "https://idp.example.com/jwks",
            "lb",
        ),
        OidcConfig::new("http://127.0.0.1:8080", "http://127.0.0.1:8080/jwks", "lb"),
        OidcConfig::new("http://[::1]:8080", "http://[::1]:8080/jwks", "lb"),
        OidcConfig::new("http://localhost:8080", "http://localhost:8080/jwks", "lb"),
    ] {
        assert!(validate_oidc_config(&ok).is_ok(), "{ok:?}");
    }

    for bad in [
        OidcConfig::new(
            "https://idp.example.com",
            "http://idp.example.com/jwks",
            "lb",
        ),
        OidcConfig::new(
            "https://idp.example.com",
            "http://evil.localhost/jwks",
            "lb",
        ),
        OidcConfig::new("https://idp.example.com", "http://localhost./jwks", "lb"),
        OidcConfig::new(
            "https://idp.example.com",
            "http://[::ffff:127.0.0.1]/jwks",
            "lb",
        ),
        OidcConfig::new(
            "ftp://idp.example.com",
            "https://idp.example.com/jwks",
            "lb",
        ),
        OidcConfig::new(
            "https://idp.example.com",
            "ftp://idp.example.com/jwks",
            "lb",
        ),
        OidcConfig::new(
            "https://u:p@idp.example.com",
            "https://idp.example.com/jwks",
            "lb",
        ),
        OidcConfig::new(
            "https://idp.example.com",
            "https://u:p@idp.example.com/k",
            "lb",
        ),
        OidcConfig::new("https://", "https://idp.example.com/jwks", "lb"),
        OidcConfig::new(
            "https://idp.example.com",
            "https://idp.example.com/jwks",
            "   ",
        ),
        OidcConfig::new(
            "https://idp.example.com",
            "https://idp.example.com/jwks",
            "lb",
        )
        .with_role_claim("   "),
    ] {
        assert!(validate_oidc_config(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn transport_jwks_fetcher_enforces_pinned_ssrf_policy() {
    use crate::safety::{OperatorPolicy, ssrf_policy_for_idp};

    let pinned = ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".into()]);
    assert_eq!(pinned.max_redirects, 0);
    let err = transport_jwks_fetcher(
        "https://evil.example.net/jwks",
        pinned.clone(),
        TlsOptions::default(),
    )
    .err()
    .unwrap();
    assert!(err.contains("refused"), "{err}");
    assert!(
        transport_jwks_fetcher(
            "https://idp.example.com/jwks",
            pinned,
            TlsOptions::default()
        )
        .is_ok()
    );
}

#[tokio::test]
async fn transport_jwks_fetcher_fetches_json_and_rejects_non_2xx_and_oversized() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http::{Response, StatusCode};
    use http_body_util::Full;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};

    use crate::safety::{CidrPermissions, OperatorPolicy, ssrf_policy_for_idp};

    struct TokioIo(TcpStream);

    impl hyper::rt::Read for TokioIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            let n = unsafe {
                let mut tbuf = ReadBuf::uninit(buf.as_mut());
                match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                    Poll::Ready(Ok(())) => tbuf.filled().len(),
                    other => return other,
                }
            };
            unsafe { buf.advance(n) };
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for TokioIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ok_body = jwks_body(vec![ed_key().public_jwk(Some("k1"))]);
    let ok_body_srv = ok_body.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let ok_body = ok_body_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let ok_body = ok_body.clone();
                    async move {
                        let resp = match req.uri().path() {
                            "/jwks" => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(ok_body)))
                                .unwrap(),
                            "/redirect" => Response::builder()
                                .status(StatusCode::FOUND)
                                .header("location", "/jwks")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                            "/oversized" => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(vec![b'x'; MAX_JWKS_BYTES + 1])))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(stream), svc)
                    .await;
            });
        }
    });

    let policy = OperatorPolicy {
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![addr.port()],
            ..CidrPermissions::default()
        },
        ..OperatorPolicy::default()
    };
    let ssrf = ssrf_policy_for_idp(&policy, &["127.0.0.1".to_string()]);

    let fetch_ok = transport_jwks_fetcher(
        &format!("http://127.0.0.1:{}/jwks", addr.port()),
        ssrf.clone(),
        TlsOptions::default(),
    )
    .unwrap();
    let got = fetch_ok().await.unwrap();
    assert_eq!(got, ok_body);

    for (path, expected_err) in [
        ("/redirect", "HTTP 302 (redirects are never followed)"),
        ("/missing", "HTTP 404 (redirects are never followed)"),
        ("/oversized", "exceeds maximum allowed size"),
    ] {
        let fetch = transport_jwks_fetcher(
            &format!("http://127.0.0.1:{}{path}", addr.port()),
            ssrf.clone(),
            TlsOptions::default(),
        )
        .unwrap();
        let err = fetch().await.unwrap_err();
        assert!(err.contains(expected_err), "path={path} err={err}");
    }

    server.abort();
}
