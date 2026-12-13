//! Official AWS SigV4 test-suite vectors (vendored from `awslabs/aws-c-auth`; see
//! `tests/fixtures/sigv4/README.md`). Canonical request, string-to-sign, signature and
//! `Authorization` header must match byte-for-byte.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use loadbench_core::transport::sigv4::{
    CanonicalOptions, EMPTY_PAYLOAD_SHA256, SigV4Credentials, SigV4Signer, X_AMZ_CONTENT_SHA256,
    parse_rfc3339, sha256_hex,
};
use serde::Deserialize;

const CASES: &[&str] = &[
    "get-header-key-duplicate",
    "get-header-value-order",
    "get-header-value-trim",
    "get-relative-relative-normalized",
    "get-relative-relative-unnormalized",
    "get-slash-dot-slash-normalized",
    "get-slash-pointless-dot-normalized",
    "get-slashes-normalized",
    "get-slashes-unnormalized",
    "get-space-normalized",
    "get-space-unnormalized",
    "get-unreserved",
    "get-utf8",
    "get-vanilla",
    "get-vanilla-query-order-encoded",
    "get-vanilla-query-order-key-case",
    "get-vanilla-query-unreserved",
    "get-vanilla-utf8-query",
    "get-vanilla-with-session-token",
    "post-header-key-case",
    "post-header-key-sort",
    "post-header-value-case",
    "post-sts-header-before",
    "post-vanilla",
    "post-vanilla-query",
    "post-x-www-form-urlencoded",
    "post-x-www-form-urlencoded-parameters",
];

#[derive(Deserialize)]
struct Context {
    credentials: ContextCredentials,
    normalize: bool,
    region: String,
    service: String,
    sign_body: bool,
    timestamp: String,
    #[serde(default)]
    omit_session_token: bool,
}

#[derive(Deserialize)]
struct ContextCredentials {
    access_key_id: String,
    secret_access_key: String,
    token: Option<String>,
}

struct ParsedRequest {
    method: String,
    path: String,
    query: Option<String>,
    headers: HeaderMap,
    body: Vec<u8>,
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sigv4")
}

fn read(case: &str, file: &str) -> String {
    let path = fixtures_dir().join(case).join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Parse the suite's raw `request.txt` (request line, `Name:value` headers, blank line,
/// body). The request target is kept verbatim (it may contain raw spaces / UTF-8).
fn parse_request(raw: &str) -> ParsedRequest {
    let (head, body) = raw.split_once("\n\n").unwrap_or((raw, ""));
    let mut lines = head.lines();
    let request_line = lines.next().expect("request line");
    let (method, rest) = request_line.split_once(' ').expect("method");
    let (target, _version) = rest.rsplit_once(' ').expect("version");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (target.to_owned(), None),
    };
    let mut headers = HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').expect("header line");
        headers.append(
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    ParsedRequest {
        method: method.to_owned(),
        path,
        query,
        headers,
        body: body.as_bytes().to_vec(),
    }
}

struct Outcome {
    canonical_request: String,
    string_to_sign: String,
    signature: String,
    authorization: String,
}

fn sign_case(case: &str) -> Outcome {
    let ctx: Context = serde_json::from_str(&read(case, "context.json")).expect("context.json");
    assert!(
        !ctx.omit_session_token,
        "{case}: omit_session_token cases are not supported"
    );
    let mut req = parse_request(&read(case, "request.txt"));
    let mut creds = SigV4Credentials::new(
        ctx.credentials.access_key_id.as_str(),
        ctx.credentials.secret_access_key.as_str(),
    );
    if let Some(token) = &ctx.credentials.token {
        creds = creds.with_session_token(token.as_str());
    }
    let payload_hash = if req.body.is_empty() {
        EMPTY_PAYLOAD_SHA256.to_owned()
    } else {
        sha256_hex(&req.body)
    };
    if ctx.sign_body {
        // aws-c-auth adds a signed `x-amz-content-sha256` header when `sign_body` is set.
        req.headers.insert(
            X_AMZ_CONTENT_SHA256,
            HeaderValue::from_str(&payload_hash).unwrap(),
        );
    }
    let now: SystemTime = parse_rfc3339(&ctx.timestamp).expect("timestamp");
    let signer = SigV4Signer::new(ctx.region, ctx.service);
    assert!(!signer.is_s3());
    let details = signer
        .sign_request_target(
            &req.method,
            &req.path,
            req.query.as_deref(),
            &mut req.headers,
            &payload_hash,
            &creds,
            now,
            CanonicalOptions {
                normalize_path: ctx.normalize,
                double_encode_path: true,
            },
        )
        .unwrap_or_else(|e| panic!("{case}: sign failed: {e}"));
    assert_eq!(
        req.headers.get("authorization").unwrap().to_str().unwrap(),
        details.authorization,
        "{case}: Authorization header not set"
    );
    Outcome {
        canonical_request: details.canonical_request,
        string_to_sign: details.string_to_sign,
        signature: details.signature,
        authorization: details.authorization,
    }
}

fn expected_authorization(case: &str) -> String {
    read(case, "header-signed-request.txt")
        .lines()
        .find_map(|l| l.strip_prefix("Authorization:"))
        .unwrap_or_else(|| panic!("{case}: no Authorization line"))
        .to_owned()
}

#[test]
fn vendored_cases_are_all_listed() {
    let mut on_disk: Vec<String> = std::fs::read_dir(fixtures_dir())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = CASES.iter().map(|s| (*s).to_owned()).collect();
    listed.sort();
    assert_eq!(on_disk, listed);
}

#[test]
fn official_vectors_match_byte_for_byte() {
    for case in CASES {
        let out = sign_case(case);
        assert_eq!(
            out.canonical_request,
            read(case, "header-canonical-request.txt"),
            "{case}: canonical request"
        );
        assert_eq!(
            out.string_to_sign,
            read(case, "header-string-to-sign.txt"),
            "{case}: string to sign"
        );
        assert_eq!(
            out.signature,
            read(case, "header-signature.txt").trim_end(),
            "{case}: signature"
        );
        assert_eq!(
            out.authorization,
            expected_authorization(case),
            "{case}: Authorization header"
        );
    }
}

/// The high-level `sign()` (wire-form `Uri`, Host derived from the authority) agrees with
/// the vector for requests whose path needs no escaping.
#[test]
fn high_level_sign_matches_get_vanilla_query_order_key_case() {
    let case = "get-vanilla-query-order-key-case";
    let ctx: Context = serde_json::from_str(&read(case, "context.json")).unwrap();
    let signer = SigV4Signer::new(ctx.region, ctx.service);
    let creds = SigV4Credentials::new(
        ctx.credentials.access_key_id.as_str(),
        ctx.credentials.secret_access_key.as_str(),
    );
    let uri: Uri = "https://example.amazonaws.com/?Param2=value2&Param1=value1"
        .parse()
        .unwrap();
    let mut headers = HeaderMap::new();
    signer
        .sign(
            &Method::GET,
            &uri,
            &mut headers,
            EMPTY_PAYLOAD_SHA256,
            &creds,
            parse_rfc3339(&ctx.timestamp).unwrap(),
        )
        .unwrap();
    assert_eq!(
        headers.get("host").unwrap(),
        "example.amazonaws.com",
        "Host derived from authority"
    );
    assert_eq!(headers.get("x-amz-date").unwrap(), "20150830T123600Z");
    assert_eq!(
        headers.get("authorization").unwrap().to_str().unwrap(),
        expected_authorization(case)
    );
}
