//! Fuzz M9 auth parsers: JOSE/JWT/JWKS (ring) and AWS SigV4 canonicalization / credential
//! endpoint responses (M10 #182).
//!
//! Invariants: never panics; a token that verifies always has an allow-listed `alg`; parsed
//! OAuth tokens are never empty; secrets present in credential documents never leak through
//! `Debug` output or error messages.
#![no_main]

use http::{HeaderMap, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;
use loadbench_core::safety::jwt::{
    JwkSet, JwtAlg, decode_unverified_header, parse_token_response, verify_jws,
};
use loadbench_core::transport::sigv4::{
    CanonicalOptions, canonical_request, parse_assume_role_with_web_identity_xml,
    parse_imds_credentials_json, parse_rfc3339,
};

const MAX_KEYS_TRIED: usize = 8;
const MAX_HEADERS: usize = 16;

/// A "secret-looking" value long and plain enough that a substring hit means a real leak, and
/// that occurs exactly once in the source document (so it cannot legitimately come back via
/// another, non-secret field such as an error `Code` or `token_type`).
fn is_distinctive(s: &str, doc: &[u8]) -> bool {
    s.len() >= 16
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
        && doc.windows(s.len()).filter(|w| *w == s.as_bytes()).count() == 1
}

fn xml_text<'a>(doc: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = doc.find(&open)? + open.len();
    let end = start + doc[start..].find(&close)?;
    Some(&doc[start..end])
}

fn fuzz_jws(token: &str, jwks: &[u8]) {
    let header = decode_unverified_header(token);
    let Ok(set) = JwkSet::from_json(jwks) else {
        return;
    };
    let _ = header
        .as_ref()
        .map(|h| h.kid.as_deref().map(|kid| set.find(kid)));
    for jwk in set.keys.iter().take(MAX_KEYS_TRIED) {
        for alg in [JwtAlg::Rs256, JwtAlg::Es256, JwtAlg::EdDsa] {
            let _ = jwk.is_compatible(alg);
            let _ = jwk.check_binding(alg);
        }
        if let Ok(claims) = verify_jws(token, jwk) {
            assert!(claims.is_object(), "verified claims must be a JSON object");
            let h = decode_unverified_header(token).expect("verified token has a header");
            assert!(
                JwtAlg::parse(&h.alg).is_ok(),
                "verified token with non-allowlisted alg"
            );
        }
    }
}

fn fuzz_token_response(body: &[u8]) {
    match parse_token_response(body) {
        Ok(tok) => {
            assert!(!tok.access_token.is_empty(), "empty access_token accepted");
            if is_distinctive(&tok.access_token, body) {
                assert!(
                    !format!("{tok:?}").contains(&tok.access_token),
                    "OAuthToken Debug leaked access_token"
                );
            }
            let _ = tok.refresh_after(std::time::Duration::from_secs(60));
        }
        Err(err) => {
            if let Ok(serde_json::Value::Object(obj)) = serde_json::from_slice(body)
                && let Some(serde_json::Value::String(t)) = obj.get("access_token")
                && is_distinctive(t, body)
            {
                assert!(
                    !err.to_string().contains(t.as_str()),
                    "token error leaked access_token"
                );
            }
        }
    }
}

fn fuzz_canonical(
    method: &str,
    path: &str,
    query: Option<&str>,
    raw_headers: &[(&[u8], &[u8])],
    payload_hash: &str,
    options: CanonicalOptions,
) {
    let mut headers = HeaderMap::new();
    for (name, value) in raw_headers.iter().take(MAX_HEADERS) {
        if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(name), HeaderValue::from_bytes(value)) {
            headers.append(n, v);
        }
    }
    if let Ok((canonical, signed)) =
        canonical_request(method, path, query, &headers, payload_hash, options)
    {
        assert!(
            canonical.starts_with(method),
            "canonical request must start with the method"
        );
        assert!(
            canonical.ends_with(payload_hash),
            "canonical request must end with the hash"
        );
        let names: Vec<&str> = if signed.is_empty() {
            Vec::new()
        } else {
            signed.split(';').collect()
        };
        assert!(
            names.windows(2).all(|w| w[0] < w[1]),
            "SignedHeaders not strictly sorted: {signed}"
        );
        assert!(
            names
                .iter()
                .all(|n| !n.bytes().any(|b| b.is_ascii_uppercase())),
            "SignedHeaders not lowercase"
        );
        let again = canonical_request(method, path, query, &headers, payload_hash, options)
            .expect("deterministic");
        assert_eq!(again, (canonical, signed));
    }
}

fn fuzz_imds(body: &[u8]) {
    let secret = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("SecretAccessKey")
                .and_then(|s| s.as_str())
                .map(str::to_owned)
        })
        .filter(|s| is_distinctive(s, body));
    match parse_imds_credentials_json(body) {
        Ok(creds) => {
            if let Some(s) = &secret {
                assert!(
                    !format!("{creds:?}").contains(s.as_str()),
                    "IMDS creds Debug leak"
                );
            }
        }
        Err(err) => {
            if let Some(s) = &secret {
                assert!(
                    !err.to_string().contains(s.as_str()),
                    "IMDS error leaked secret"
                );
                assert!(
                    !format!("{err:?}").contains(s.as_str()),
                    "IMDS error Debug leak"
                );
            }
        }
    }
}

fn fuzz_sts(body: &[u8]) {
    let secret = std::str::from_utf8(body)
        .ok()
        .and_then(|doc| xml_text(doc, "SecretAccessKey"))
        .map(str::to_owned)
        .filter(|s| is_distinctive(s, body));
    match parse_assume_role_with_web_identity_xml(body) {
        Ok(creds) => {
            if let Some(s) = &secret {
                assert!(
                    !format!("{creds:?}").contains(s.as_str()),
                    "STS creds Debug leak"
                );
            }
        }
        Err(err) => {
            if let Some(s) = &secret {
                assert!(
                    !err.to_string().contains(s.as_str()),
                    "STS error leaked secret"
                );
            }
        }
    }
}

// Input layout: `[case u8]` then case-specific bytes; multi-field cases use NUL-separated
// fields so seeds stay hand-craftable:
// * 0 JWS: `token \0 jwks-json`
// * 1 OAuth token response JSON
// * 2 SigV4 canonical request: `method \0 path \0 query \0 payload-hash \0 headers`, with
//   `headers` as `name: value` lines and `case` bits 4/5 = normalize / double-encode path
// * 3 IMDS credentials JSON, 4 STS `AssumeRoleWithWebIdentity` XML, 5 RFC 3339 timestamp
fuzz_target!(|data: &[u8]| {
    let Some((&case, body)) = data.split_first() else {
        return;
    };
    match case % 6 {
        0 => {
            let mut parts = body.splitn(2, |b| *b == 0);
            let token = String::from_utf8_lossy(parts.next().unwrap_or_default());
            let jwks = parts.next().unwrap_or_default();
            fuzz_jws(&token, jwks);
        }
        1 => fuzz_token_response(body),
        2 => {
            let parts: Vec<&[u8]> = body.splitn(5, |b| *b == 0).collect();
            let field =
                |i: usize| String::from_utf8_lossy(parts.get(i).copied().unwrap_or_default());
            let method = field(0);
            let path = field(1);
            let query = field(2);
            let payload_hash = field(3);
            let raw_headers: &[u8] = parts.get(4).copied().unwrap_or_default();
            let headers: Vec<(&[u8], &[u8])> = raw_headers
                .split(|b| *b == b'\n')
                .filter_map(|line| {
                    let colon = line.iter().position(|b| *b == b':')?;
                    let (name, value) = line.split_at(colon);
                    Some((name, value[1..].trim_ascii()))
                })
                .collect();
            fuzz_canonical(
                &method,
                &path,
                (!query.is_empty()).then_some(query.as_ref()),
                &headers,
                &payload_hash,
                CanonicalOptions {
                    normalize_path: case & 0x10 != 0,
                    double_encode_path: case & 0x20 != 0,
                },
            );
        }
        3 => fuzz_imds(body),
        4 => fuzz_sts(body),
        _ => {
            let _ = parse_rfc3339(&String::from_utf8_lossy(body));
        }
    }
});
