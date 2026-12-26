use std::time::{Duration, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair};
use serde_json::{Map, Value};

use crate::safety::taint::REDACTED;

use super::{
    GCP_DEFAULT_TOKEN_URI, GcpServiceAccountKey, Jwk, JwkSet, JwtAlg, JwtError, JwtSigningKey,
    MAX_JWT_BYTES, build_assertion_claims, client_credentials_form, decode_unverified_header,
    jwt_bearer_form, parse_token_response, sign_jwt, verify_jws,
};

/// ring's public 2048-bit RSA test key (`ring/tests/rsa_test_private_key_2048.p8`), stored
/// without PEM armor; test-only, never a real credential.
const RING_TEST_RSA_PKCS8_B64: &str = concat!(
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDIp4UApaJQ247T",
    "bIW43Pg8S+GVMRT6qsdhbg6iSSL6a3qwH4VYLIFcw73rXtRnYrxTasyqi3JwWwDO",
    "8xay7FCPuWlyQbnjQjhBnMz3M57riwYhR69PWTL2E9m8CucL9tVtRDLoPhN2dYdT",
    "G/qd1WUxdBJEvnXovJImufpEtLihATWNfou3XQxySk8R7Od3diY/rv55YS6x1xZG",
    "536JgoZr4UAOr8NYDTE5tBqqc4AYc3LyLjW9VbKISWFlyIHtFU1YESRcUtVswJ1J",
    "FtTypQvPWuCiY39M+mv52q/BE9uoODtt19pt2Nsi2FEKjTEVmDMIkJoaAzJReqVe",
    "iW4VQkmzAgMBAAECggEAI6TukZDa5rY6BwDOOGq4hi2Moy4W5fiUdpBQdS+80PNq",
    "1gKjc2hkipATGs67uKnnfoIIXXtsFt1zpU+1ho9IOF/dhXh7hw1qZO1v07IN1xXZ",
    "Puw3DkdwMBqSoT7mkE+G1mQ5DtyIJJD4OyFLQeJ4mXJfFGspEvD8nXiIJtBbw+3c",
    "MzbUJRYwTWfTxIHfkq7uuXUs1zn3hGm1Ku3WIQo/e3+y1eiecSTqJqrGGWLtZjB6",
    "689c59RI0leT6jM4tizOIQ3BkUXAetn/HRFbKZRcNFhh0e7+G6QIVTFX/wXHbLZs",
    "JWkPzHxNX2USoWqgpnmgiGZSGTbAt/CJ492NeX0K8QKBgQD4W6jcKVAjlu6SKrhV",
    "lhO8RdjYs4IC+Mi4/1eyhvCtgtPhrHxWb/5zHPrlYZrt3E5rdhvcshNkcOM9cS1M",
    "xwPCnJshs+eWnjXwkl+tWy3ceroc21xAhu9XHrPqNLuyX04YHV/B0Rg23aC+/C8a",
    "Qmikq30yeLxFpTiz0jQdSDgnFwKBgQDO1BfuiMQBoDRDYfUx3NfwJXcw5AX81U62",
    "5OU5aOZc5WBC3I/F4W5S5r3D3CbsiunD+JGxxEuR+xFjSinxQkT9hQ/Vjp5PX53w",
    "J1WmGQmM/VyBlSN6htfCR/Y8ra9nuUiV1qphlTrckdy1wY2VreK/RG3QZcFRlrlv",
    "+mFWGXaTxQKBgQC/yYCHq3uQUDChPU4mAYPyAvomtdBzXQ0cF0rwuVXIl9vpTNqj",
    "oU6cNEfntM0AW/1O7OEtN3LUQHyq6Ogzfwf/VBJUH2p6nGhJA6/Q3jV3Kmrod9kw",
    "l0LiQvpqpRhA8WoMIzrcIA0T6WgFtBbnr1rBtxAyVpwFKEa2TmAiMK/0NwKBgDW7",
    "gCQmP9W0Sx+eWVcE6symzxpSgwO2XubA/JQ3nnFP3fxA1NExybmb3Hz/utUFGcoh",
    "z6gBOSjJszC6Wb8l2kqKwRxYGuTAEIYNkgC+zG5mfBvmJPt2AKOmkmAdN06ZIjRb",
    "OpRzcoFPG6nUiPXz4M6T9nuHk/ugTri6sYLuxpGJAoGBALI0mlazlyncjdZYq8GN",
    "nN8HaQu6uMahky1cgJjnN5LSq8jC03gEhHwyPlFSmjKVXD0En2YyQC5dEZAtFde7",
    "6EJMAqtU3ZbEDADY/0H1ajcguEPUXBtey/xQ2y5tWgsXtaF0PeIfamGlgC2pAnH7",
    "2m5MbRKuM5IiUql/qXNlOreq",
);

pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(crate) fn rsa_pkcs8_der() -> Vec<u8> {
    STANDARD.decode(RING_TEST_RSA_PKCS8_B64).unwrap()
}

pub(crate) fn rsa_key() -> JwtSigningKey {
    JwtSigningKey::from_pem(
        pem("PRIVATE KEY", &rsa_pkcs8_der()).as_bytes(),
        JwtAlg::Rs256,
    )
    .expect("rsa pkcs8")
}

pub(crate) fn ec_key() -> JwtSigningKey {
    let doc = EcdsaKeyPair::generate_pkcs8(
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &SystemRandom::new(),
    )
    .unwrap();
    JwtSigningKey::from_pem(pem("PRIVATE KEY", doc.as_ref()).as_bytes(), JwtAlg::Es256)
        .expect("ec pkcs8")
}

pub(crate) fn ed_key() -> JwtSigningKey {
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    JwtSigningKey::from_pem(pem("PRIVATE KEY", doc.as_ref()).as_bytes(), JwtAlg::EdDsa)
        .expect("ed25519 pkcs8")
}

pub(crate) fn b64(v: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
}

fn sample_claims() -> Value {
    serde_json::json!({"sub": "user-1", "iss": "https://idp.example.com", "n": 1})
}

#[test]
fn alg_parse_allowlist_rejects_none_hs256_and_case_variants() {
    assert_eq!(JwtAlg::parse("RS256").unwrap(), JwtAlg::Rs256);
    assert_eq!("ES256".parse::<JwtAlg>().unwrap(), JwtAlg::Es256);
    assert_eq!(JwtAlg::parse("EdDSA").unwrap().as_str(), "EdDSA");
    for bad in ["none", "HS256", "HS512", "rs256", "PS256", "ES384", ""] {
        assert!(
            matches!(JwtAlg::parse(bad), Err(JwtError::UnsupportedAlg(_))),
            "{bad} must be rejected"
        );
    }
}

#[test]
fn round_trip_sign_verify_all_algs() {
    for key in [rsa_key(), ec_key(), ed_key()] {
        let jwk = key.public_jwk(Some("k1"));
        let token = sign_jwt(Some("k1"), &sample_claims(), &key).unwrap();
        assert_eq!(token.split('.').count(), 3);
        assert!(!token.contains('='));
        let header = decode_unverified_header(&token).unwrap();
        assert_eq!(header.alg, key.alg().as_str());
        assert_eq!(header.kid.as_deref(), Some("k1"));
        assert_eq!(header.typ.as_deref(), Some("JWT"));
        let claims = verify_jws(&token, &jwk).unwrap();
        assert_eq!(claims, sample_claims());
    }
}

#[test]
fn es256_signature_is_fixed_length_r_s() {
    let key = ec_key();
    let token = sign_jwt(None, &sample_claims(), &key).unwrap();
    let sig = URL_SAFE_NO_PAD
        .decode(token.rsplit('.').next().unwrap())
        .unwrap();
    assert_eq!(sig.len(), 64);
}

#[test]
fn alg_none_and_hs256_tokens_rejected() {
    let jwk = rsa_key().public_jwk(None);
    let payload = b64(&sample_claims());
    for alg in ["none", "HS256"] {
        let header = b64(&serde_json::json!({"alg": alg, "typ": "JWT"}));
        for sig in ["", "c2ln"] {
            let token = format!("{header}.{payload}.{sig}");
            let err = verify_jws(&token, &jwk).unwrap_err();
            assert!(matches!(err, JwtError::UnsupportedAlg(_)), "{alg}: {err}");
        }
    }
    // An HS256 token must never be verified against an `oct` key either.
    let oct = Jwk {
        kty: "oct".to_string(),
        ..Jwk::default()
    };
    let header = b64(&serde_json::json!({"alg": "HS256"}));
    assert!(verify_jws(&format!("{header}.{payload}.c2ln"), &oct).is_err());
}

#[test]
fn tampered_payload_and_signature_rejected() {
    for key in [rsa_key(), ec_key(), ed_key()] {
        let jwk = key.public_jwk(None);
        let token = sign_jwt(None, &sample_claims(), &key).unwrap();
        let parts: Vec<&str> = token.split('.').collect();

        let forged = b64(&serde_json::json!({"sub": "admin", "n": 1}));
        let tampered = format!("{}.{}.{}", parts[0], forged, parts[2]);
        assert_eq!(
            verify_jws(&tampered, &jwk).unwrap_err(),
            JwtError::BadSignature
        );

        let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        sig[5] ^= 0x01;
        let tampered = format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(&sig));
        assert_eq!(
            verify_jws(&tampered, &jwk).unwrap_err(),
            JwtError::BadSignature
        );

        let stripped = format!("{}.{}.", parts[0], parts[1]);
        assert!(verify_jws(&stripped, &jwk).is_err());
    }
}

#[test]
fn wrong_key_rejected() {
    let token = sign_jwt(None, &sample_claims(), &ed_key()).unwrap();
    let other = ed_key().public_jwk(None);
    assert_eq!(
        verify_jws(&token, &other).unwrap_err(),
        JwtError::BadSignature
    );
}

#[test]
fn jwk_alg_use_kty_key_ops_and_curve_mismatch_rejected() {
    let key = rsa_key();
    let token = sign_jwt(None, &sample_claims(), &key).unwrap();
    let good = key.public_jwk(None);
    assert!(verify_jws(&token, &good).is_ok());

    let cases = [
        Jwk {
            alg: Some("ES256".to_string()),
            ..good.clone()
        },
        Jwk {
            alg: Some("HS256".to_string()),
            ..good.clone()
        },
        Jwk {
            use_: Some("enc".to_string()),
            ..good.clone()
        },
        Jwk {
            kty: "EC".to_string(),
            ..good.clone()
        },
        Jwk {
            kty: "oct".to_string(),
            ..good.clone()
        },
        Jwk {
            key_ops: Some(vec!["encrypt".to_string()]),
            ..good.clone()
        },
    ];
    for jwk in cases {
        assert!(
            matches!(verify_jws(&token, &jwk), Err(JwtError::KeyMismatch(_))),
            "{jwk:?}"
        );
    }

    // Unbound JWK (no use/alg) is accepted when kty matches.
    let unbound = Jwk {
        use_: None,
        alg: None,
        ..good
    };
    assert!(verify_jws(&token, &unbound).is_ok());

    let ec = ec_key();
    let ec_token = sign_jwt(None, &sample_claims(), &ec).unwrap();
    let wrong_crv = Jwk {
        crv: Some("P-384".to_string()),
        ..ec.public_jwk(None)
    };
    assert!(matches!(
        verify_jws(&ec_token, &wrong_crv),
        Err(JwtError::KeyMismatch(_))
    ));
    // ES256 token vs RSA JWK.
    assert!(matches!(
        verify_jws(&ec_token, &key.public_jwk(None)),
        Err(JwtError::KeyMismatch(_))
    ));
}

#[test]
fn crit_header_and_malformed_tokens_rejected() {
    let payload = b64(&sample_claims());
    let header = b64(&serde_json::json!({"alg": "RS256", "crit": ["b64"], "b64": false}));
    assert!(matches!(
        decode_unverified_header(&format!("{header}.{payload}.c2ln")),
        Err(JwtError::Malformed(_))
    ));
    for bad in ["", "a.b", "a.b.c.d", "!!!.e30.c2ln", "e30=.e30.c2ln"] {
        assert!(decode_unverified_header(bad).is_err(), "{bad}");
    }
    let huge = "a".repeat(MAX_JWT_BYTES + 1);
    assert!(decode_unverified_header(&huge).is_err());
}

#[test]
fn sign_jwt_enforces_max_jwt_bytes_exact_boundary_without_leaking_claims() {
    let key = ed_key();
    let secret_claim = ["synthetic", "claim", "do-not-echo"].join("-");
    // Ed25519 signature is 64 bytes -> 86 base64url chars. Adjust kid length so we hit exact
    // MAX_JWT_BYTES without tripping base64url's unreachable `4k + 1` residue.
    let mut exact_token = None;
    'search: for kid_len in 1..=4 {
        let kid = "k".repeat(kid_len);
        for pad_len in 11_800..12_400 {
            let mut claims = sample_claims();
            claims["secret_note"] = Value::from(secret_claim.as_str());
            claims["pad"] = Value::from("p".repeat(pad_len));
            if let Ok(tok) = sign_jwt(Some(&kid), &claims, &key)
                && tok.len() == MAX_JWT_BYTES
            {
                exact_token = Some((kid, tok));
                break 'search;
            }
        }
    }
    let (kid, tok) = exact_token.expect("found exact MAX_JWT_BYTES signed JWT");
    assert_eq!(tok.len(), MAX_JWT_BYTES);
    assert!(verify_jws(&tok, &key.public_jwk(Some(&kid))).is_ok());

    let mut oversized = sample_claims();
    oversized["secret_note"] = Value::from(secret_claim.as_str());
    oversized["pad"] = Value::from("p".repeat(MAX_JWT_BYTES));
    let err = sign_jwt(Some(&kid), &oversized, &key).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, JwtError::Malformed(_)), "{err:?}");
    assert!(msg.contains(&MAX_JWT_BYTES.to_string()), "{msg}");
    assert!(!msg.contains(&secret_claim), "claim leaked: {msg}");
    assert!(!msg.contains("pppp"), "padding leaked: {msg}");
}

#[test]
fn compact_jwt_size_budget_covers_pq_and_hybrid_signature_sizes() {
    let roles: Vec<String> = (0..16).map(|i| format!("platform-group-{i}")).collect();
    let claims = serde_json::json!({
        "iss": "https://idp.example.com/realms/loadbench",
        "aud": "loadbench-ui",
        "sub": "operator-alice",
        "exp": 1_700_003_600u64,
        "roles": roles,
    });
    let payload_b64 = b64(&claims);

    for (alg, raw_sig_bytes) in [
        ("ML-DSA-44", 2420usize),
        ("ML-DSA-65", 3309usize),
        ("ML-DSA-87", 4627usize),
        ("ML-DSA-87+ES256", 4691usize),
    ] {
        let header_b64 = b64(&serde_json::json!({ "alg": alg, "typ": "JWT", "kid": "pq-1" }));
        let sig_b64 = URL_SAFE_NO_PAD.encode(vec![0x5Au8; raw_sig_bytes]);
        let token = format!("{header_b64}.{payload_b64}.{sig_b64}");
        assert!(
            token.len() < MAX_JWT_BYTES,
            "{alg} token ({} B) exceeds MAX_JWT_BYTES ({MAX_JWT_BYTES})",
            token.len()
        );
        let parsed = decode_unverified_header(&token).expect("PQ-sized JWS passes framing cap");
        assert_eq!(parsed.alg, alg);
    }

    // One byte past MAX_JWT_BYTES is rejected without echoing token contents.
    let header_b64 = b64(&serde_json::json!({ "alg": "ML-DSA-87", "typ": "JWT", "kid": "pq-1" }));
    let overhead = header_b64.len() + 1 + payload_b64.len() + 1;
    let oversized_sig = "B".repeat(MAX_JWT_BYTES - overhead + 1);
    let oversized = format!("{header_b64}.{payload_b64}.{oversized_sig}");
    assert_eq!(oversized.len(), MAX_JWT_BYTES + 1);
    let msg = decode_unverified_header(&oversized)
        .unwrap_err()
        .to_string();
    assert!(msg.contains(&MAX_JWT_BYTES.to_string()), "{msg}");
    assert!(!msg.contains("BBBB"), "{msg}");
}

#[test]
fn errors_never_echo_the_token() {
    let jwk = rsa_key().public_jwk(None);
    let header = b64(&serde_json::json!({"alg": "none"}));
    let token = format!("{header}.{}.SECRETSIG", b64(&sample_claims()));
    let msg = verify_jws(&token, &jwk).unwrap_err().to_string();
    assert!(!msg.contains(&header));
    assert!(!msg.contains("SECRETSIG"));
}

#[test]
fn sec1_ec_pem_rejected_with_conversion_hint() {
    let pem_text = pem("EC PRIVATE KEY", b"not-a-real-key");
    let err = JwtSigningKey::from_pem(pem_text.as_bytes(), JwtAlg::Es256).unwrap_err();
    assert_eq!(err, JwtError::Sec1EcKeyUnsupported);
    let msg = err.to_string();
    assert!(msg.contains("PKCS#8"));
    assert!(msg.contains("openssl pkcs8 -topk8"));
}

#[test]
fn encrypted_and_missing_pem_rejected() {
    let enc = pem("ENCRYPTED PRIVATE KEY", b"not-a-real-key");
    assert!(matches!(
        JwtSigningKey::from_pem(enc.as_bytes(), JwtAlg::Rs256),
        Err(JwtError::InvalidKey(_))
    ));
    let cert_only = pem("CERTIFICATE", b"not-a-cert");
    assert!(matches!(
        JwtSigningKey::from_pem(cert_only.as_bytes(), JwtAlg::Rs256),
        Err(JwtError::InvalidKey(_))
    ));
    // Wrong algorithm for the key type.
    let ed_doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    assert!(matches!(
        JwtSigningKey::from_pem(
            pem("PRIVATE KEY", ed_doc.as_ref()).as_bytes(),
            JwtAlg::Rs256
        ),
        Err(JwtError::InvalidKey(_))
    ));
}

#[test]
fn pkcs1_rsa_pem_accepted_and_matches_pkcs8() {
    let der = rsa_pkcs8_der();
    // PKCS#8 header for rsaEncryption is 26 bytes; the OCTET STRING holds the PKCS#1 key.
    assert_eq!(&der[22..24], &[0x04, 0x82]);
    let pkcs1 = &der[26..];
    let pkcs1_pem = pem("RSA PRIVATE KEY", pkcs1);
    // Leading non-key PEM blocks are skipped.
    let bundle = format!("{}{}", pem("CERTIFICATE", b"ignored"), pkcs1_pem);
    let key = JwtSigningKey::from_pem(bundle.as_bytes(), JwtAlg::Rs256).unwrap();
    assert_eq!(key.public_jwk(None), rsa_key().public_jwk(None));
    let token = sign_jwt(None, &sample_claims(), &key).unwrap();
    assert!(verify_jws(&token, &rsa_key().public_jwk(None)).is_ok());

    assert!(matches!(
        JwtSigningKey::from_pem(pkcs1_pem.as_bytes(), JwtAlg::Es256),
        Err(JwtError::InvalidKey(_))
    ));
}

#[test]
fn signing_key_debug_is_redacted() {
    let pem_text = pem("PRIVATE KEY", &rsa_pkcs8_der());
    let key = JwtSigningKey::from_pem(pem_text.as_bytes(), JwtAlg::Rs256).unwrap();
    let dbg = format!("{key:?}");
    assert!(dbg.contains(REDACTED));
    assert!(!dbg.contains(&RING_TEST_RSA_PKCS8_B64[40..80]));
}

#[test]
fn assertion_claims_have_random_jti_and_registered_claims_win() {
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut extra = Map::new();
    extra.insert("iss".to_string(), Value::from("attacker"));
    extra.insert("tenant".to_string(), Value::from("t1"));
    let a = build_assertion_claims(
        "client-a",
        "svc",
        "https://auth.example.com/token",
        Duration::from_secs(300),
        now,
        Some(&extra),
    );
    assert_eq!(a["iss"], "client-a");
    assert_eq!(a["sub"], "svc");
    assert_eq!(a["aud"], "https://auth.example.com/token");
    assert_eq!(a["iat"], 1_700_000_000u64);
    assert_eq!(a["exp"], 1_700_000_300u64);
    assert_eq!(a["tenant"], "t1");
    let jti = a["jti"].as_str().unwrap();
    assert_eq!(jti.len(), 32);
    assert!(jti.chars().all(|c| c.is_ascii_hexdigit()));
    let b = build_assertion_claims("c", "s", "a", Duration::from_secs(1), now, None);
    assert_ne!(a["jti"], b["jti"]);
}

#[test]
fn oauth_forms_are_urlencoded() {
    let form = client_credentials_form(
        "client id",
        "test-secret-not-real&x=1",
        Some("read write"),
        Some("https://api.example.com"),
    );
    assert_eq!(
        form,
        "grant_type=client_credentials&client_id=client+id&\
         client_secret=test-secret-not-real%26x%3D1&scope=read+write&\
         audience=https%3A%2F%2Fapi.example.com"
    );
    assert_eq!(
        client_credentials_form("c", "s", None, None),
        "grant_type=client_credentials&client_id=c&client_secret=s"
    );
    assert_eq!(
        jwt_bearer_form("aaa.bbb.ccc", Some("x")),
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&\
         assertion=aaa.bbb.ccc&scope=x"
    );
    assert!(!jwt_bearer_form("a.b.c", None).contains("scope"));
}

#[test]
fn token_response_parsing_and_refresh_after() {
    let tok = parse_token_response(
        br#"{"access_token":"test-token-not-real","token_type":"bearer","expires_in":3600}"#,
    )
    .unwrap();
    assert_eq!(tok.access_token, "test-token-not-real");
    assert_eq!(tok.token_type, "bearer");
    assert_eq!(tok.expires_in, Some(3600));
    assert_eq!(
        tok.refresh_after(Duration::from_secs(5)),
        Duration::from_secs(2880)
    );
    let dbg = format!("{tok:?}");
    assert!(dbg.contains(REDACTED));
    assert!(!dbg.contains("test-token-not-real"));

    let s = parse_token_response(br#"{"access_token":"t","expires_in":"10"}"#).unwrap();
    assert_eq!(s.token_type, "Bearer");
    assert_eq!(s.expires_in, Some(10));
    assert_eq!(
        s.refresh_after(Duration::from_secs(5)),
        Duration::from_secs(8)
    );

    let zero = parse_token_response(br#"{"access_token":"t","expires_in":0}"#).unwrap();
    assert_eq!(
        zero.refresh_after(Duration::from_secs(5)),
        Duration::from_secs(1)
    );

    let none = parse_token_response(br#"{"access_token":"t"}"#).unwrap();
    assert_eq!(none.expires_in, None);
    assert_eq!(
        none.refresh_after(Duration::from_secs(42)),
        Duration::from_secs(42)
    );

    let err = parse_token_response(
        br#"{"error":"invalid_client","error_description":"test-secret-not-real"}"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("invalid_client"));
    assert!(!err.to_string().contains("test-secret-not-real"));
    assert!(parse_token_response(br#"{"access_token":""}"#).is_err());
    assert!(parse_token_response(b"not json").is_err());
    assert!(parse_token_response(b"[]").is_err());
}

fn sa_json(token_uri: Option<&str>) -> Vec<u8> {
    let mut v = serde_json::json!({
        "type": "service_account",
        "project_id": "demo-project",
        "private_key_id": "kid-123",
        "private_key": pem("PRIVATE KEY", &rsa_pkcs8_der()),
        "client_email": "svc@demo-project.iam.gserviceaccount.com",
        "client_id": "1234",
    });
    if let Some(uri) = token_uri {
        v["token_uri"] = Value::from(uri);
    }
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn gcp_service_account_parse_and_assertion_verifies() {
    let sa = GcpServiceAccountKey::from_json(&sa_json(None)).unwrap();
    assert_eq!(sa.client_email, "svc@demo-project.iam.gserviceaccount.com");
    assert_eq!(sa.private_key_id.as_deref(), Some("kid-123"));
    assert_eq!(sa.token_uri, GCP_DEFAULT_TOKEN_URI);

    let dbg = format!("{sa:?}");
    assert!(dbg.contains(REDACTED));
    assert!(!dbg.contains("BEGIN PRIVATE KEY"));
    assert!(!dbg.contains(&RING_TEST_RSA_PKCS8_B64[40..80]));

    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let scope = "https://www.googleapis.com/auth/devstorage.read_only";
    let assertion = sa.gcp_assertion(scope, now).unwrap();
    let header = decode_unverified_header(&assertion).unwrap();
    assert_eq!(header.alg, "RS256");
    assert_eq!(header.kid.as_deref(), Some("kid-123"));
    let claims = verify_jws(&assertion, &rsa_key().public_jwk(Some("kid-123"))).unwrap();
    assert_eq!(claims["iss"], "svc@demo-project.iam.gserviceaccount.com");
    assert_eq!(claims["scope"], scope);
    assert_eq!(claims["aud"], GCP_DEFAULT_TOKEN_URI);
    assert_eq!(claims["iat"], 1_700_000_000u64);
    assert_eq!(claims["exp"], 1_700_003_600u64);

    let custom =
        GcpServiceAccountKey::from_json(&sa_json(Some("https://oauth2.example.test/token")))
            .unwrap();
    let claims = verify_jws(
        &custom.gcp_assertion("s", now).unwrap(),
        &rsa_key().public_jwk(None),
    )
    .unwrap();
    assert_eq!(claims["aud"], "https://oauth2.example.test/token");
}

#[test]
fn gcp_service_account_rejects_bad_input() {
    assert!(GcpServiceAccountKey::from_json(b"{}").is_err());
    assert!(GcpServiceAccountKey::from_json(b"nope").is_err());
    let mut v: Value = serde_json::from_slice(&sa_json(None)).unwrap();
    v["type"] = Value::from("authorized_user");
    assert!(GcpServiceAccountKey::from_json(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut v: Value = serde_json::from_slice(&sa_json(None)).unwrap();
    v["private_key"] = Value::from(pem("EC PRIVATE KEY", b"x"));
    let err = GcpServiceAccountKey::from_json(&serde_json::to_vec(&v).unwrap()).unwrap_err();
    assert_eq!(err, JwtError::Sec1EcKeyUnsupported);
}

#[test]
fn jwk_set_parses_mixed_keys() {
    let ed = ed_key();
    let set = JwkSet {
        keys: vec![
            Jwk {
                kty: "oct".to_string(),
                kid: Some("sym".to_string()),
                ..Jwk::default()
            },
            ed.public_jwk(Some("ed")),
        ],
    };
    let json = serde_json::to_vec(&set).unwrap();
    let parsed = JwkSet::from_json(&json).unwrap();
    assert_eq!(parsed, set);
    assert!(parsed.find("ed").unwrap().is_compatible(JwtAlg::EdDsa));
    assert!(!parsed.find("sym").unwrap().is_compatible(JwtAlg::EdDsa));
    assert!(parsed.find("missing").is_none());
    assert!(
        JwkSet::from_json(br#"{"keys":[{"kty":"RSA","x5c":["abc"],"n":"AQ","e":"AQAB"}]}"#).is_ok()
    );
    assert!(JwkSet::from_json(b"{}").is_err());
}
