use std::time::{Duration, UNIX_EPOCH};

use super::*;

/// `base64("test-key-not-real")` — a fake, low-entropy key.
const KEY_B64: &str = "dGVzdC1rZXktbm90LXJlYWw=";

fn creds() -> AzureSharedKeyCredentials {
    AzureSharedKeyCredentials::new("testaccount", KEY_B64)
}

/// 2023-11-14T22:13:20Z (Tuesday).
fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

/// Known-answer test. The string-to-sign below was written by hand from the
/// Microsoft "Authorize with Shared Key" (Blob, version 2009-09-19+) layout, and the
/// expected signature was computed independently with Python:
/// `base64(hmac.new(b"test-key-not-real", sts.encode(), sha256).digest())`.
#[test]
fn known_answer_get_with_range_and_query() {
    let mut headers = HeaderMap::new();
    headers.insert("range", HeaderValue::from_static("bytes=0-1023"));
    headers.insert("x-ms-client-request-id", HeaderValue::from_static("req-1"));
    let uri: Uri =
        "https://testaccount.blob.core.windows.net/container/blob.bin?timeout=30&Comp=metadata"
            .parse()
            .unwrap();
    let sts =
        shared_key_string_to_sign_and_sign(&Method::GET, &uri, &mut headers, 0, &creds(), now())
            .unwrap();
    let expected = "GET\n\n\n\n\n\n\n\n\n\n\nbytes=0-1023\n\
                    x-ms-client-request-id:req-1\n\
                    x-ms-date:Tue, 14 Nov 2023 22:13:20 GMT\n\
                    x-ms-version:2021-08-06\n\
                    /testaccount/container/blob.bin\n\
                    comp:metadata\n\
                    timeout:30";
    assert_eq!(sts, expected);
    assert_eq!(
        headers.get(AUTHORIZATION).unwrap(),
        format!(
            "SharedKey testaccount:{}{}",
            "rWo+OtrRGOdTJp6gC83CJyOmdpFc6U/v", "MOzgcPxEYeQ="
        )
        .as_str()
    );
    assert!(headers.get(AUTHORIZATION).unwrap().is_sensitive());
    assert_eq!(
        headers.get(X_MS_DATE).unwrap(),
        "Tue, 14 Nov 2023 22:13:20 GMT"
    );
    assert_eq!(headers.get(X_MS_VERSION).unwrap(), AZURE_STORAGE_VERSION);
}

/// Second known answer (PUT with body): Content-Length and Content-Type populated.
#[test]
fn known_answer_put_with_content_length() {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("text/plain"));
    headers.insert("x-ms-blob-type", HeaderValue::from_static("BlockBlob"));
    let uri: Uri = "https://testaccount.blob.core.windows.net/container/hello.txt"
        .parse()
        .unwrap();
    let sts =
        shared_key_string_to_sign_and_sign(&Method::PUT, &uri, &mut headers, 11, &creds(), now())
            .unwrap();
    assert_eq!(
        sts,
        "PUT\n\n\n11\n\ntext/plain\n\n\n\n\n\n\n\
         x-ms-blob-type:BlockBlob\n\
         x-ms-date:Tue, 14 Nov 2023 22:13:20 GMT\n\
         x-ms-version:2021-08-06\n\
         /testaccount/container/hello.txt"
    );
    assert_eq!(
        headers.get(AUTHORIZATION).unwrap(),
        format!(
            "SharedKey testaccount:{}{}",
            "NrkcoNrd5lN10ZnRyHfIpDa2BvpFpb0M", "M9yN82kq0gY="
        )
        .as_str()
    );
}

#[test]
fn range_changes_the_signature() {
    let uri: Uri = "https://testaccount.blob.core.windows.net/c/b"
        .parse()
        .unwrap();
    let mut a = HeaderMap::new();
    a.insert("range", HeaderValue::from_static("bytes=0-99"));
    let mut b = HeaderMap::new();
    b.insert("range", HeaderValue::from_static("bytes=100-199"));
    let sts_a =
        shared_key_string_to_sign_and_sign(&Method::GET, &uri, &mut a, 0, &creds(), now()).unwrap();
    sign_shared_key(&Method::GET, &uri, &mut b, 0, &creds(), now()).unwrap();
    assert!(sts_a.contains("\nbytes=0-99\n"));
    assert_ne!(a.get(AUTHORIZATION), b.get(AUTHORIZATION));
}

#[test]
fn existing_date_and_version_are_kept_and_multi_valued_query_sorted() {
    let mut headers = HeaderMap::new();
    headers.insert(
        X_MS_DATE,
        HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
    );
    headers.insert(X_MS_VERSION, HeaderValue::from_static("2020-10-02"));
    let uri: Uri = "https://testaccount.blob.core.windows.net/c?restype=container&comp=list&include=snapshots&include=metadata"
        .parse()
        .unwrap();
    let sts =
        shared_key_string_to_sign_and_sign(&Method::GET, &uri, &mut headers, 0, &creds(), now())
            .unwrap();
    assert!(sts.ends_with(
        "x-ms-date:Mon, 01 Jan 2024 00:00:00 GMT\nx-ms-version:2020-10-02\n\
         /testaccount/c\ncomp:list\ninclude:metadata,snapshots\nrestype:container"
    ));
}

#[test]
fn invalid_inputs_are_rejected() {
    let uri: Uri = "https://a.example.com/c/b".parse().unwrap();
    let mut headers = HeaderMap::new();
    let bad_key = AzureSharedKeyCredentials::new("testaccount", "not base64!!");
    assert_eq!(
        sign_shared_key(&Method::GET, &uri, &mut headers, 0, &bad_key, now()),
        Err(AzureSignError::InvalidKey)
    );
    let bad_account = AzureSharedKeyCredentials::new("Test/Account", KEY_B64);
    assert_eq!(
        sign_shared_key(&Method::GET, &uri, &mut headers, 0, &bad_account, now()),
        Err(AzureSignError::InvalidAccount)
    );
    assert_eq!(
        sign_shared_key(
            &Method::GET,
            &uri,
            &mut headers,
            0,
            &creds(),
            UNIX_EPOCH - Duration::from_secs(1)
        ),
        Err(AzureSignError::TimeOutOfRange)
    );
}

#[test]
fn strip_removes_only_auth_headers() {
    let uri: Uri = "https://testaccount.blob.core.windows.net/c/b"
        .parse()
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("range", HeaderValue::from_static("bytes=0-1"));
    sign_shared_key(&Method::GET, &uri, &mut headers, 0, &creds(), now()).unwrap();
    assert_eq!(headers.len(), 4);
    strip_azure_auth_headers(&mut headers);
    assert_eq!(headers.len(), 1);
    assert!(headers.contains_key("range"));
}

#[test]
fn sas_is_appended_and_merged() {
    let plain: Uri = "https://acct.blob.core.windows.net/c/b".parse().unwrap();
    assert_eq!(
        apply_sas_token(&plain, "?sv=2021-08-06&sig=abc%2B")
            .unwrap()
            .to_string(),
        "https://acct.blob.core.windows.net/c/b?sv=2021-08-06&sig=abc%2B"
    );
    let with_query: Uri = "https://acct.blob.core.windows.net/c/b?timeout=5"
        .parse()
        .unwrap();
    assert_eq!(
        apply_sas_token(&with_query, "sv=2021-08-06&sig=x")
            .unwrap()
            .to_string(),
        "https://acct.blob.core.windows.net/c/b?timeout=5&sv=2021-08-06&sig=x"
    );
    assert_eq!(apply_sas_token(&with_query, "?").unwrap(), with_query);
    let root: Uri = "https://acct.blob.core.windows.net".parse().unwrap();
    assert_eq!(
        apply_sas_token(&root, "sig=x").unwrap().to_string(),
        "https://acct.blob.core.windows.net/?sig=x"
    );
    assert_eq!(
        apply_sas_token(&plain, "sig=x#frag"),
        Err(AzureSignError::InvalidSas)
    );
    assert_eq!(
        apply_sas_token(&plain, "sig=a b"),
        Err(AzureSignError::InvalidSas)
    );
}

#[test]
fn rfc1123_formatting() {
    assert_eq!(rfc1123(now()).unwrap(), "Tue, 14 Nov 2023 22:13:20 GMT");
    assert_eq!(
        rfc1123(UNIX_EPOCH).unwrap(),
        "Thu, 01 Jan 1970 00:00:00 GMT"
    );
}

#[test]
fn debug_redacts_key_and_zeroize_clears_it() {
    let mut c = creds();
    let dbg = format!("{c:?}");
    assert!(!dbg.contains(KEY_B64));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("testaccount"));
    c.zeroize();
    assert!(c.key_b64.is_empty());
}
