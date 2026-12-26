use super::*;
use loadbench_core::config;

#[test]
fn har_import_extracts_auth_cookie_api_key_and_validates_schema() {
    let har = r#"{
          "log": {
            "version": "1.2",
            "entries": [
              {
                "request": {
                  "method": "GET",
                  "url": "https://api.example.com/v1/profile?api_key=har_key_123",
                  "headers": [
                    { "name": "Authorization", "value": "<auth-header>" },
                    { "name": "Cookie", "value": "session=har_sess_999" },
                    { "name": "Host", "value": "api.example.com" }
                  ]
                }
              },
              {
                "request": {
                  "method": "POST",
                  "url": "https://api.example.com/v1/orders",
                  "headers": [
                    { "name": "Content-Type", "value": "application/json" },
                    { "name": "X-Api-Key", "value": "xkey_456" }
                  ],
                  "postData": {
                    "mimeType": "application/json",
                    "text": "{\"item\":\"widget\",\"qty\":2}"
                  }
                }
              }
            ]
          }
        }"#;

    let har = har.replace("<auth-header>", &format!("{} har_tok_abc", "Bearer"));
    let res = import_har_str(&har).expect("HAR import should succeed");
    assert_eq!(res.imported_steps, 2);
    assert!(res.yaml.contains("${AUTH_TOKEN}"));
    assert!(res.yaml.contains("${COOKIE}"));
    assert!(res.yaml.contains("${API_KEY}"));
    assert!(!res.yaml.contains("har_tok_abc"));
    assert!(!res.yaml.contains("har_sess_999"));
    assert!(!res.yaml.contains("har_key_123"));
    assert!(!res.yaml.contains("xkey_456"));
    assert!(res.yaml.contains("post: \"/v1/orders\""));
    assert!(res.yaml.contains("\"qty\": 2"));

    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
}

#[test]
fn har_import_rewrites_sensitive_query_params_beyond_canonical_names() {
    let har = r#"{
          "log": {
            "entries": [
              {
                "request": {
                  "method": "GET",
                  "url": "https://api.example.com/login?session_token=har_session_secret&password=har_password_secret&q=rust",
                  "headers": []
                }
              }
            ]
          }
        }"#;

    let res = import_har_str(har).expect("HAR import should succeed");
    assert!(
        res.yaml.contains("session_token=${SESSION_TOKEN}"),
        "{}",
        res.yaml
    );
    assert!(res.yaml.contains("password=${PASSWORD}"), "{}", res.yaml);
    assert!(!res.yaml.contains("har_session_secret"));
    assert!(!res.yaml.contains("har_password_secret"));
    assert!(res.required_env_vars.contains(&"SESSION_TOKEN".to_string()));
    assert!(res.required_env_vars.contains(&"PASSWORD".to_string()));
    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
}

#[test]
fn har_import_rejects_empty_archive() {
    let har = r#"{"log":{"version":"1.2","entries":[]}}"#;
    let err = import_har_str(har).unwrap_err();
    assert!(matches!(err, HarImportError::EmptyArchive));
}

#[test]
fn har_import_file_enforces_size_cap_and_allows_valid_file() {
    let dir = std::env::temp_dir().join(format!("loadbench_har_cap_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let big = dir.join("big.har");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(crate::common::MAX_IMPORTER_FILE_BYTES + 1)
        .unwrap();
    let err = import_har_file(&big).unwrap_err();
    assert!(err.to_string().contains("maximum size"), "{err}");

    let ok = dir.join("ok.har");
    std::fs::write(
        &ok,
        r#"{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://api.example.com/ping","headers":[]}}]}}"#,
    )
    .unwrap();
    assert_eq!(import_har_file(&ok).unwrap().imported_steps, 1);

    let _ = std::fs::remove_dir_all(&dir);
}
