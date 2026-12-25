use super::*;

fn jar_with_host_and_secure_cookies() -> VuCookieJar {
    let jar = VuCookieJar::new();
    let url = Url::parse("https://api.example.com/login").unwrap();
    let mut response = HeaderMap::new();
    response.append(
        SET_COOKIE,
        HeaderValue::from_static("sid=host-cookie-value; Path=/"),
    );
    response.append(
        SET_COOKIE,
        HeaderValue::from_static("secureonly=secure-cookie-value; Path=/; Secure"),
    );
    jar.store_response_cookies(&url, &response);
    jar
}

fn applied_cookie_header(jar: &VuCookieJar, url: &str) -> Option<String> {
    let mut headers = HeaderMap::new();
    jar.apply_request_cookies(&Url::parse(url).unwrap(), &mut headers);
    headers.get(COOKIE).map(|v| v.to_str().unwrap().to_string())
}

#[test]
fn cookies_stay_host_only_and_secure_cookies_require_https() {
    let jar = jar_with_host_and_secure_cookies();

    for url in [
        "https://unrelated.example.com/",
        "https://sub.api.example.com/",
    ] {
        assert_eq!(
            applied_cookie_header(&jar, url),
            None,
            "stored cookie must not leak to {url}"
        );
    }

    let https = applied_cookie_header(&jar, "https://api.example.com/dashboard").unwrap();
    assert!(https.contains("sid=host-cookie-value"), "{https}");
    assert!(https.contains("secureonly=secure-cookie-value"), "{https}");

    let http = applied_cookie_header(&jar, "http://api.example.com/dashboard").unwrap();
    assert!(http.contains("sid=host-cookie-value"), "{http}");
    assert!(
        !http.contains("secureonly=secure-cookie-value"),
        "Secure cookie must not be sent over http: {http}"
    );
}

#[test]
fn explicit_cookie_header_is_not_overwritten_by_stored_cookies() {
    let jar = jar_with_host_and_secure_cookies();
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, HeaderValue::from_static("manual=explicit-value"));

    jar.apply_request_cookies(
        &Url::parse("https://api.example.com/dashboard").unwrap(),
        &mut headers,
    );

    assert_eq!(
        headers.get(COOKIE).unwrap().to_str().unwrap(),
        "manual=explicit-value"
    );
}
