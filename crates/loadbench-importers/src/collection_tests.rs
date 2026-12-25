use super::*;

#[test]
fn templates_become_env_placeholders() {
    let mut env = BTreeSet::new();
    for (raw, want) in [
        ("{{ base_url }}/a", "${BASE_URL}/a"),
        ("{{_.api.key}}", "${API_KEY}"),
        ("{{$guid}}", "${GUID}"),
        ("a {% uuid 'v4' %} b", "a ${UUID} b"),
        ("{{}}", "${VALUE}"),
        ("{{open", "{ {open"),
        ("plain", "plain"),
    ] {
        assert_eq!(convert_templates(raw, &mut env), want);
    }
    assert!(env.contains("BASE_URL") && env.contains("API_KEY"));
}

#[test]
fn unparseable_json_bodies_still_hide_secrets() {
    let mut env = BTreeSet::new();
    let raw = r#"{"user":"admin","password":"hunter2","otp": {{otp}}, "note":"a \"q\" b"}"#;
    let (body, _) = build_body(Body::Json(raw.to_string()), &mut env);
    let Some(ImportedBody::Raw(text)) = body else {
        panic!("expected raw body")
    };
    assert!(!text.contains("hunter2"), "{text}");
    assert!(text.contains(r#""otp":${OTP}"#), "{text}");
    assert!(text.contains(r#""password":"${PASSWORD}""#), "{text}");
    assert!(text.contains(r#"a \"q\" b"#), "{text}");

    // Not JSON even with placeholders quoted: fall back to key/value redaction.
    let broken = r#"{"token": "abc123", "x": [1, {{a}}"#;
    let (body, _) = build_body(Body::Json(broken.to_string()), &mut env);
    let Some(ImportedBody::Raw(text)) = body else {
        panic!("expected raw body")
    };
    assert!(!text.contains("abc123"), "{text}");
    assert!(env.contains("PASSWORD") && env.contains("TOKEN"));
}

#[test]
fn urls_split_without_leaking_userinfo() {
    let parts = split_url("https://user:pw@a.example.com:8443/x?y=1#frag").unwrap();
    assert_eq!(parts.0, "https://a.example.com:8443");
    assert_eq!(parts.1.as_deref(), Some("a.example.com"));
    assert_eq!((parts.2.as_str(), parts.3.as_deref()), ("/x", Some("y=1")));
    let parts = split_url("${BASE}:80/v1?a=b").unwrap();
    assert_eq!(parts.0, "${BASE}:80");
    assert_eq!((parts.1, parts.2.as_str()), (None, "/v1"));
    assert_eq!(split_url("${BASE}").unwrap().2, "/");
    assert!(split_url("ftp://a.example.com").is_err());
    assert_eq!(encode("a b ${X}&"), "a+b+${X}%26");
    assert_eq!(encode("a${b"), "a%24%7Bb");
}

#[test]
fn graphql_templates_and_url_query_encoding_are_consistent() {
    let mut env = BTreeSet::new();
    let (body, ct) = build_body(
        Body::GraphQl {
            query: "query {{op_name}}($id: ID!) { user(id: $id) { id } }".to_string(),
            operation_name: Some("{{op_name}}".to_string()),
            variables: Some(r#"{"id": {{user_id}}, "password": "secret-pw"}"#.to_string()),
        },
        &mut env,
    );
    assert_eq!(ct.as_deref(), Some("application/json"));
    let Some(ImportedBody::Raw(text)) = body else {
        panic!("expected raw body for unquoted placeholder variables");
    };
    assert!(!text.contains("secret-pw"), "{text}");
    assert!(text.contains(r#""operationName":"${OP_NAME}""#), "{text}");
    assert!(text.contains(r#""id":${USER_ID}"#), "{text}");
    assert!(text.contains(r#""password":"${PASSWORD}""#), "{text}");
    assert!(env.contains("OP_NAME") && env.contains("USER_ID") && env.contains("PASSWORD"));

    let res = build_spec(
        "s",
        vec![Request {
            name: "search".to_string(),
            method: "GET".to_string(),
            url: "https://api.example.com/search?q=hello world&enc=a%20b&var={{tok}}&flag"
                .to_string(),
            query: vec![("q".to_string(), "hello world".to_string())],
            ..Default::default()
        }],
        Vec::new(),
    )
    .unwrap();
    assert!(
        res.yaml
            .contains("get: \"/search?q=hello+world&enc=a+b&var=${TOK}&flag\""),
        "{}",
        res.yaml
    );
    assert_eq!(res.yaml.matches("q=hello+world").count(), 1, "{}", res.yaml);
}

#[test]
fn decode_query_component_preserves_placeholders_and_leniently_decodes() {
    assert_eq!(decode_query_component("${A%20B}"), "${A%20B}");
    assert_eq!(decode_query_component("${A+B}"), "${A+B}");
    assert_eq!(
        decode_query_component("a+b%20${X%20Y}+c%21%zz%2"),
        "a b ${X%20Y} c!%zz%2"
    );
    assert_eq!(
        decode_query_component("pre+1${UNTERM+a%20b"),
        "pre 1${UNTERM a b"
    );
    assert_eq!(decode_query_component("%c3%a9+${OK}"), "é ${OK}");
}
