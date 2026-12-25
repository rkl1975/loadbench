use super::*;
use loadbench_core::config::{self, EnvOptions, ProcessEnv};

#[test]
fn cli_init_from_har_writes_valid_schema_file() {
    let dir = std::env::temp_dir();
    let har_path = dir.join("loadbench_test_capture.har");
    let out_path = dir.join("loadbench_test_from_har.yaml");

    let har_json = r#"{
          "log": {
            "version": "1.2",
            "entries": [
              {
                "request": {
                  "method": "GET",
                  "url": "https://api.example.com/v1/items?token=tok_secret_99",
                  "headers": [
                    { "name": "Authorization", "value": "Bearer har_secret_123" },
                    { "name": "Cookie", "value": "sid=har_cookie_456" }
                  ]
                }
              }
            ]
          }
        }"#;
    std::fs::write(&har_path, har_json).unwrap();

    assert_eq!(
        run_init_from_har(&har_path, Some(&out_path)),
        ExitCode::SUCCESS
    );
    let content = std::fs::read_to_string(&out_path).unwrap();
    assert!(content.contains("${AUTH_TOKEN}"));
    assert!(content.contains("${COOKIE}"));
    assert!(content.contains("${TOKEN}"));
    assert!(!content.contains("har_secret_123"));
    assert!(!content.contains("har_cookie_456"));
    assert!(!content.contains("tok_secret_99"));

    config::validate_file_with_env(
        &out_path,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated YAML must validate");

    let _ = std::fs::remove_file(har_path);
    let _ = std::fs::remove_file(out_path);
}
