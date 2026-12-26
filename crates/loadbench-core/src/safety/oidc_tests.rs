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
async fn token_without_kid_handles_overlapping_rotation_and_caps_candidates() {
    let a = ed_key();
    let b = ed_key();
    let c = ed_key();
    let rsa = rsa_key();
    let tok_a = sign_jwt(None, &claims_with(json!({})), &a).unwrap();
    let tok_b = sign_jwt(None, &claims_with(json!({})), &b).unwrap();
    let tok_c = sign_jwt(None, &claims_with(json!({})), &c).unwrap();
    let fetches = Arc::new(AtomicUsize::new(0));

    // One EdDSA key + one RSA key: exactly one compatible -> accepted.
    let cache = JwksCache::default();
    let body = jwks_body(vec![a.public_jwk(Some("a")), rsa.public_jwk(Some("r"))]);
    assert!(
        cache
            .verify(&tok_a, counting_fetch(&fetches, body))
            .await
            .is_ok()
    );

    // Two overlapping EdDSA keys during rotation: tokens from either key verify, unknown fails.
    let cache = JwksCache::default();
    let body = jwks_body(vec![a.public_jwk(Some("a")), b.public_jwk(Some("b"))]);
    assert!(
        cache
            .verify(&tok_a, counting_fetch(&fetches, body.clone()))
            .await
            .is_ok()
    );
    assert!(
        cache
            .verify(&tok_b, counting_fetch(&fetches, body.clone()))
            .await
            .is_ok()
    );
    assert!(
        cache
            .verify(&tok_c, counting_fetch(&fetches, body))
            .await
            .is_err()
    );

    // Exceeding MAX_KIDLESS_CANDIDATE_KEYS fails deterministically without looping refreshes.
    let cache = JwksCache::default();
    let fetches = Arc::new(AtomicUsize::new(0));
    let mut keys: Vec<Jwk> = (0..MAX_KIDLESS_CANDIDATE_KEYS)
        .map(|i| ed_key().public_jwk(Some(&format!("k{i}"))))
        .collect();
    keys.push(a.public_jwk(Some("overflow")));
    let err = cache
        .verify(&tok_a, counting_fetch(&fetches, jwks_body(keys)))
        .await
        .unwrap_err();
    assert_eq!(err.http_status(), 401);
    assert!(err.to_string().contains("exceeds"), "{err}");
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn same_kid_in_place_replacement_refreshes_after_cooldown_and_bounds_forgeries() {
    let old = ed_key();
    let rotated = ed_key();
    let attacker = ed_key();
    let cache = JwksCache::with_timing_for_tests(
        Duration::from_secs(60),
        Duration::from_secs(900),
        Duration::from_secs(1),
        Duration::from_secs(30),
    );
    let fetches = Arc::new(AtomicUsize::new(0));

    let t_old = sign_jwt(Some("k1"), &claims_with(json!({})), &old).unwrap();
    let t_new = sign_jwt(Some("k1"), &claims_with(json!({})), &rotated).unwrap();
    let t_forged = sign_jwt(Some("k1"), &claims_with(json!({})), &attacker).unwrap();
    let old_jwks = jwks_body(vec![old.public_jwk(Some("k1"))]);
    let new_jwks = jwks_body(vec![rotated.public_jwk(Some("k1"))]);

    cache
        .verify(&t_old, counting_fetch(&fetches, old_jwks))
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Same-kid replacement within cooldown: rejected without upstream refresh.
    assert!(
        cache
            .verify(&t_new, counting_fetch(&fetches, new_jwks.clone()))
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // After cooldown: refreshes once on signature failure and accepts the rotated k1 token.
    tokio::time::advance(Duration::from_secs(61)).await;
    cache
        .verify(&t_new, counting_fetch(&fetches, new_jwks.clone()))
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // Forged k1 tokens right after refresh cannot amplify upstream requests.
    for _ in 0..5 {
        assert!(
            cache
                .verify(&t_forged, counting_fetch(&fetches, new_jwks.clone()))
                .await
                .is_err()
        );
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn cache_max_age_expires_and_removes_retired_keys_fail_closed() {
    let k1 = ed_key();
    let k2 = ed_key();
    let cache = JwksCache::with_timing_for_tests(
        Duration::from_secs(10),
        Duration::from_secs(30),
        Duration::from_secs(1),
        Duration::from_secs(5),
    );
    let fetches = Arc::new(AtomicUsize::new(0));
    let t1 = sign_jwt(Some("k1"), &claims_with(json!({})), &k1).unwrap();
    let t2 = sign_jwt(Some("k2"), &claims_with(json!({})), &k2).unwrap();
    let t_unknown = sign_jwt(Some("unknown"), &claims_with(json!({})), &ed_key()).unwrap();

    // Load k1 initially.
    cache
        .verify(
            &t1,
            counting_fetch(&fetches, jwks_body(vec![k1.public_jwk(Some("k1"))])),
        )
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Fresh cache + transient on-demand refresh failure keeps valid k1 usable.
    tokio::time::advance(Duration::from_secs(11)).await;
    assert!(
        cache
            .verify(&t_unknown, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err("temporary outage".to_string()))
            })
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
    cache
        .verify(
            &t1,
            counting_fetch(&fetches, jwks_body(vec![k1.public_jwk(Some("k1"))])),
        )
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // Past max_age: refreshes automatically and removes retired k1.
    tokio::time::advance(Duration::from_secs(20)).await;
    cache
        .verify(
            &t2,
            counting_fetch(&fetches, jwks_body(vec![k2.public_jwk(Some("k2"))])),
        )
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
    assert!(
        cache
            .verify(
                &t1,
                counting_fetch(&fetches, jwks_body(vec![k2.public_jwk(Some("k2"))])),
            )
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 3);

    // Past max_age again with failing refresh: clears expired cache and fails closed.
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(
        cache
            .verify(&t2, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err("idp down".to_string()))
            })
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 4);
    assert_eq!(cache.key_count().await, 0);
}

#[tokio::test(start_paused = true)]
async fn failed_fetch_uses_short_exponential_backoff_not_full_cooldown() {
    let key = ed_key();
    let token = sign_jwt(Some("k1"), &claims_with(json!({})), &key).unwrap();
    let jwks = jwks_body(vec![key.public_jwk(Some("k1"))]);
    let cache = JwksCache::with_timing_for_tests(
        Duration::from_secs(60),
        Duration::from_secs(900),
        Duration::from_secs(1),
        Duration::from_secs(4),
    );
    let fetches = Arc::new(AtomicUsize::new(0));

    // Attempt 1 fails -> backoff is 1s (not 60s).
    assert!(
        cache
            .verify(&token, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err("err-1".to_string()))
            })
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Blocked at 500ms.
    tokio::time::advance(Duration::from_millis(500)).await;
    assert!(
        cache
            .verify(&token, counting_fetch(&fetches, jwks.clone()))
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Attempt 2 runs after 1s and fails -> backoff doubles to 2s.
    tokio::time::advance(Duration::from_millis(600)).await;
    assert!(
        cache
            .verify(&token, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err("err-2".to_string()))
            })
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // Still blocked at 1.5s.
    tokio::time::advance(Duration::from_millis(1500)).await;
    assert!(
        cache
            .verify(&token, counting_fetch(&fetches, jwks.clone()))
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // Attempt 3 succeeds after 2s total (far sooner than the 60s success cooldown).
    tokio::time::advance(Duration::from_millis(600)).await;
    cache
        .verify(&token, counting_fetch(&fetches, jwks))
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn concurrent_refresh_coalesces_into_single_idp_fetch() {
    let key1 = ed_key();
    let key2 = ed_key();
    let t1 = sign_jwt(Some("k1"), &claims_with(json!({})), &key1).unwrap();
    let t2 = sign_jwt(Some("k2"), &claims_with(json!({})), &key2).unwrap();
    let jwks1 = jwks_body(vec![key1.public_jwk(Some("k1"))]);
    let jwks2 = jwks_body(vec![key2.public_jwk(Some("k2"))]);

    // 1. Cold cache success coalesces 16 callers into 1 fetch.
    let cache = Arc::new(JwksCache::with_timing_for_tests(
        Duration::from_secs(0),
        Duration::from_secs(900),
        Duration::from_secs(1),
        Duration::from_secs(30),
    ));
    let fetches = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let cache = Arc::clone(&cache);
        let fetches = Arc::clone(&fetches);
        let tok = t1.clone();
        let body = jwks1.clone();
        handles.push(tokio::spawn(async move {
            cache
                .verify(&tok, move || {
                    let fetches = Arc::clone(&fetches);
                    async move {
                        fetches.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok(body)
                    }
                })
                .await
        }));
    }
    for h in handles {
        assert!(h.await.unwrap().is_ok());
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // 2. Rotation refresh coalesces 16 callers into 1 fetch.
    let mut handles = Vec::new();
    for _ in 0..16 {
        let cache = Arc::clone(&cache);
        let fetches = Arc::clone(&fetches);
        let tok = t2.clone();
        let body = jwks2.clone();
        handles.push(tokio::spawn(async move {
            cache
                .verify(&tok, move || {
                    let fetches = Arc::clone(&fetches);
                    async move {
                        fetches.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok(body)
                    }
                })
                .await
        }));
    }
    for h in handles {
        assert!(h.await.unwrap().is_ok());
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // 3. Cold cache failure coalesces 16 callers into 1 fetch.
    let cold_fail = Arc::new(JwksCache::with_timing_for_tests(
        Duration::from_secs(60),
        Duration::from_secs(900),
        Duration::from_secs(5),
        Duration::from_secs(30),
    ));
    let fail_fetches = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let cache = Arc::clone(&cold_fail);
        let fetches = Arc::clone(&fail_fetches);
        let tok = t1.clone();
        handles.push(tokio::spawn(async move {
            cache
                .verify(&tok, move || {
                    let fetches = Arc::clone(&fetches);
                    async move {
                        fetches.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Err("upstream 503".to_string())
                    }
                })
                .await
        }));
    }
    for h in handles {
        assert!(h.await.unwrap().is_err());
    }
    assert_eq!(fail_fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pq_hybrid_jwks_with_overlapping_rotation_fits_budget_and_enforces_cap() {
    let active = ed_key();
    let token = sign_jwt(Some("classical-active"), &claims_with(json!({})), &active).unwrap();
    let mut keys: Vec<Value> =
        vec![serde_json::to_value(active.public_jwk(Some("classical-active"))).unwrap()];
    // 16 overlapping PQ/hybrid-sized JWK entries (~4.8 KiB base64url each, unknown fields ignored).
    let pq_pub_b64 = "A".repeat(4800);
    for i in 0..16 {
        keys.push(json!({
            "kty": "AKP",
            "alg": "ML-DSA-87",
            "kid": format!("pq-rot-{i}"),
            "pub": pq_pub_b64,
        }));
    }
    let body = serde_json::to_vec(&json!({ "keys": keys })).unwrap();
    assert!(
        body.len() < MAX_JWKS_BYTES,
        "16 PQ/hybrid JWKs ({} B) should fit 256 KiB",
        body.len()
    );
    let fetches = Arc::new(AtomicUsize::new(0));
    JwksCache::default()
        .verify(&token, counting_fetch(&fetches, body.clone()))
        .await
        .expect("PQ overlapping rotation JWKS accepted");

    let mut over = body;
    over.pop();
    over.resize(MAX_JWKS_BYTES, b' ');
    over.push(b'}');
    assert_eq!(over.len(), MAX_JWKS_BYTES + 1);
    let err = JwksCache::default()
        .verify(&token, counting_fetch(&fetches, over))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("exceeds"), "{err}");
}

#[tokio::test(start_paused = true)]
async fn cancelled_fetch_still_enforces_failure_backoff() {
    let key = ed_key();
    let token = sign_jwt(Some("k1"), &claims_with(json!({})), &key).unwrap();
    let jwks = jwks_body(vec![key.public_jwk(Some("k1"))]);
    let cache = JwksCache::with_timing_for_tests(
        Duration::from_secs(60),
        Duration::from_secs(900),
        Duration::from_secs(2),
        Duration::from_secs(60),
    );
    let fetches = Arc::new(AtomicUsize::new(0));

    // Abort mid-fetch via timeout.
    let res = tokio::time::timeout(
        Duration::from_millis(10),
        cache.verify(&token, || {
            fetches.fetch_add(1, Ordering::SeqCst);
            async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok(jwks.clone())
            }
        }),
    )
    .await;
    assert!(res.is_err(), "expected timeout cancellation");
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Immediate retry is blocked by failure backoff (no IdP amplification on disconnect floods).
    assert!(
        cache
            .verify(&token, counting_fetch(&fetches, jwks.clone()))
            .await
            .is_err()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // After backoff expires, recovery succeeds.
    tokio::time::advance(Duration::from_secs(3)).await;
    cache
        .verify(&token, counting_fetch(&fetches, jwks))
        .await
        .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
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
