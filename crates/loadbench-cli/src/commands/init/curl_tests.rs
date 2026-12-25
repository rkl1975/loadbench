use super::*;
use crate::commands::validate::run_validate;
use crate::test_support::TestTempDir;

#[test]
fn cli_init_from_curl_writes_valid_schema_file() {
    let dir = TestTempDir::new("init_curl");
    let out_path = dir.join("from_curl.yaml");
    let cmd = r#"curl -H "Authorization: Bearer tok_123" -H "Cookie: sid=abc" "https://api.example.com/v1/items?api_key=xyz""#;

    assert_eq!(
        run_init_from_curl(Some(cmd), Some(&out_path)),
        ExitCode::SUCCESS
    );
    let content = std::fs::read_to_string(&out_path).unwrap();
    assert!(content.contains("${AUTH_TOKEN}"));
    assert!(content.contains("${COOKIE}"));
    assert!(content.contains("${API_KEY}"));
    assert!(!content.contains("tok_123"));
    assert!(!content.contains("sid=abc"));
    assert!(!content.contains("xyz"));
    assert_eq!(run_validate(&out_path, true, false), ExitCode::SUCCESS);

    assert_eq!(run_init_from_curl(None, None), ExitCode::from(3));
    for flag in [
        "--from-curl",
        "--from-har",
        "--from-openapi",
        "--from-postman",
        "--from-graphql",
        "--from-proto",
        "--from-insomnia",
        "--from-bruno",
    ] {
        assert!(
            INIT_MISSING_SOURCE_ERROR.contains(flag),
            "missing flag {flag} in INIT_MISSING_SOURCE_ERROR"
        );
    }
    assert_eq!(run_init_from_curl(Some("curl"), None), ExitCode::from(3));
}
