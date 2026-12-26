use super::*;
use loadbench_core::config::{self, EnvOptions, ProcessEnv};

#[test]
fn postman_import_handles_nested_folders_auth_and_graphql() {
    let collection = r#"{
          "info": {
            "name": "Commerce API",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
          },
          "variable": [
            { "key": "baseUrl", "value": "https://api.example.com" }
          ],
          "auth": {
            "type": "bearer",
            "bearer": [{ "key": "token", "value": "pm_bearer_secret_123", "type": "string" }]
          },
          "item": [
            {
              "name": "Users",
              "item": [
                {
                  "name": "Get Profile",
                  "request": {
                    "method": "GET",
                    "url": {
                      "raw": "{{baseUrl}}/v1/profile?api_key=raw_q_secret",
                      "host": ["{{baseUrl}}"],
                      "path": ["v1", "profile"]
                    },
                    "header": [
                      { "key": "X-Custom", "value": "hello" }
                    ]
                  }
                },
                {
                  "name": "GraphQL Query",
                  "request": {
                    "method": "POST",
                    "url": "{{baseUrl}}/graphql",
                    "body": {
                      "mode": "graphql",
                      "graphql": {
                        "query": "query GetOrder($id: ID!) { order(id: $id) { id total } }",
                        "variables": "{\"id\": \"ord_99\"}"
                      }
                    }
                  }
                }
              ]
            },
            {
              "name": "Admin",
              "auth": {
                "type": "apikey",
                "apikey": [
                  { "key": "key", "value": "X-Admin-Key" },
                  { "key": "value", "value": "admin_secret_999" },
                  { "key": "in", "value": "header" }
                ]
              },
              "item": [
                {
                  "name": "Create Item",
                  "request": {
                    "method": "POST",
                    "url": "{{baseUrl}}/v1/items",
                    "header": [
                      { "key": "Content-Type", "value": "application/json" }
                    ],
                    "body": {
                      "mode": "raw",
                      "raw": "{\"name\":\"widget\",\"qty\":3}",
                      "options": { "raw": { "language": "json" } }
                    }
                  }
                },
                {
                  "name": "Basic Health",
                  "request": {
                    "method": "GET",
                    "auth": {
                      "type": "basic",
                      "basic": [
                        { "key": "username", "value": "alice" },
                        { "key": "password", "value": "hunter2" }
                      ]
                    },
                    "url": "{{baseUrl}}/health"
                  }
                }
              ]
            }
          ]
        }"#;

    let res = import_postman_str(collection).expect("Postman import should succeed");
    assert_eq!(res.imported_steps, 4);
    assert!(res.yaml.contains("target: \"https://api.example.com\""));
    assert!(res.yaml.contains("- name: \"users_get_profile\""));
    assert!(res.yaml.contains("- name: \"users_graphql_query\""));
    assert!(res.yaml.contains("- name: \"admin_create_item\""));
    assert!(res.yaml.contains("- name: \"admin_basic_health\""));
    assert!(res.yaml.contains("Bearer ${AUTH_TOKEN}"));
    assert!(res.yaml.contains("Basic ${BASIC_AUTH}"));
    assert!(res.yaml.contains("${X_ADMIN_KEY}"));
    assert!(res.yaml.contains("${API_KEY}"));
    assert!(res.yaml.contains("\"operationName\": \"GetOrder\""));
    assert!(res.yaml.contains("\"id\": \"ord_99\""));
    assert!(res.yaml.contains("\"qty\": 3"));

    // Ensure no raw secrets leaked into the generated YAML.
    assert!(!res.yaml.contains("pm_bearer_secret_123"));
    assert!(!res.yaml.contains("raw_q_secret"));
    assert!(!res.yaml.contains("admin_secret_999"));
    assert!(!res.yaml.contains("hunter2"));

    config::validate_str_with_env(
        &res.yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated Postman YAML must validate with allow_unresolved_env: true");
}

#[test]
fn postman_import_rejects_empty_collection() {
    let empty = r#"{"info":{"name":"Empty"},"item":[]}"#;
    let err = import_postman_str(empty).unwrap_err();
    assert!(matches!(err, PostmanImportError::EmptyCollection));
}

#[test]
fn postman_url_object_resolves_host_scheme_and_masks_query_secrets() {
    let collection = r#"{
          "info": { "name": "UrlObject Regression" },
          "variable": [
            { "key": "baseUrl", "value": "https://api.example.com/" },
            { "key": "apiHost", "value": "internal.example.local" },
            { "key": "auth_token", "value": "raw_leak_value_should_never_appear" }
          ],
          "item": [
            {
              "name": "Object With Scheme Host",
              "request": {
                "method": "GET",
                "url": {
                  "host": ["{{baseUrl}}"],
                  "port": "8443",
                  "path": ["v2", "users"],
                  "query": [
                    { "key": "session_ref", "value": "{{auth_token}}" },
                    { "key": "api_key", "value": "{{customKeyVar}}" },
                    { "key": "page", "value": "1" }
                  ]
                }
              }
            },
            {
              "name": "Object With Http Protocol And Host Var",
              "request": {
                "method": "GET",
                "url": {
                  "protocol": "http",
                  "host": ["{{apiHost}}"],
                  "path": ["{{dynamicPath}}", "status"]
                }
              }
            }
          ]
        }"#;

    let res = import_postman_str(collection).expect("Postman URL object import should succeed");
    assert_eq!(res.imported_steps, 2);
    assert!(
        res.yaml
            .contains("target: \"https://api.example.com:8443\""),
        "unexpected yaml:\n{}",
        res.yaml
    );
    assert!(
        !res.yaml.contains("https://https://"),
        "must not emit double scheme:\n{}",
        res.yaml
    );
    assert!(
        res.yaml
            .contains("get: \"/v2/users?session_ref=${AUTH_TOKEN}&api_key=${API_KEY}&page=1\""),
        "unexpected query rendering:\n{}",
        res.yaml
    );
    assert!(
        !res.yaml.contains("raw_leak_value_should_never_appear"),
        "secret variable must be masked"
    );
    // `customKeyVar` in `api_key` query was replaced by canonical `${API_KEY}` and must not
    // pollute required_env_vars with an unused `CUSTOMKEYVAR`.
    assert!(!res.required_env_vars.contains(&"CUSTOMKEYVAR".to_string()));
    assert!(res.required_env_vars.contains(&"AUTH_TOKEN".to_string()));
    assert!(res.required_env_vars.contains(&"API_KEY".to_string()));
    assert!(
        res.yaml
            .contains("get: \"http://internal.example.local/${DYNAMICPATH}/status\""),
        "expected http:// + resolved host + substituted path:\n{}",
        res.yaml
    );

    config::validate_str_with_env(
        &res.yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated YAML must pass validation");
}

#[test]
fn postman_urlencoded_sets_content_type_and_preserves_env_placeholders() {
    let collection = r#"{
          "info": { "name": "OAuth Form" },
          "variable": [
            { "key": "grant", "value": "client_credentials" }
          ],
          "item": [
            {
              "name": "Token Request",
              "request": {
                "method": "POST",
                "url": "https://auth.example.com/oauth/token",
                "body": {
                  "mode": "urlencoded",
                  "urlencoded": [
                    { "key": "grant_type", "value": "{{grant}}" },
                    { "key": "client_secret", "value": "{{client_secret}}" },
                    { "key": "scope", "value": "read write" }
                  ]
                }
              }
            },
            {
              "name": "Custom Content Type Form",
              "request": {
                "method": "POST",
                "url": "https://auth.example.com/oauth/custom",
                "header": [
                  { "key": "content-type", "value": "application/x-www-form-urlencoded; charset=utf-8" }
                ],
                "body": {
                  "mode": "urlencoded",
                  "urlencoded": [
                    { "key": "user", "value": "alice" }
                  ]
                }
              }
            }
          ]
        }"#;

    let res = import_postman_str(collection).expect("urlencoded import should succeed");
    assert!(
        res.yaml
            .contains("\"Content-Type\": \"application/x-www-form-urlencoded\""),
        "missing default Content-Type:\n{}",
        res.yaml
    );
    assert!(
        res.yaml
            .contains("\"content-type\": \"application/x-www-form-urlencoded; charset=utf-8\""),
        "existing case-insensitive Content-Type must be preserved:\n{}",
        res.yaml
    );
    assert!(
            res.yaml
                .contains("body: \"grant_type=client_credentials&client_secret=${CLIENT_SECRET}&scope=read+write\""),
            "env placeholder must remain unencoded while literal spaces are form-encoded:\n{}",
            res.yaml
        );
    assert_eq!(res.required_env_vars, vec!["CLIENT_SECRET".to_string()]);

    let mut env = std::collections::HashMap::new();
    env.insert("CLIENT_SECRET".to_string(), "top_secret_val".to_string());
    let validated = config::validate_str_with_env(&res.yaml, &env, EnvOptions::default())
        .expect("urlencoded YAML must resolve env placeholders and validate");
    assert!(!validated.has_unresolved_env);
    let spec = validated.spec.expect("spec must deserialize");
    assert_eq!(
        spec.scenarios[0].steps[0].body.as_deref(),
        Some("grant_type=client_credentials&client_secret=top_secret_val&scope=read+write")
    );
}

#[test]
fn postman_urlencoded_tracks_literal_env_placeholders_in_required_env_vars() {
    let collection = r#"{
          "info": { "name": "Literal Env Form" },
          "item": [
            {
              "name": "Form Step",
              "request": {
                "method": "POST",
                "url": "https://auth.example.com/oauth/token",
                "body": {
                  "mode": "urlencoded",
                  "urlencoded": [
                    { "key": "client_secret", "value": "${MY_CLIENT_SECRET}" },
                    { "key": "literal_dollar", "value": "${not_valid}" }
                  ]
                }
              }
            }
          ]
        }"#;

    let res = import_postman_str(collection).expect("urlencoded import should succeed");
    assert!(
        res.yaml.contains(
            "body: \"client_secret=${MY_CLIENT_SECRET}&literal_dollar=%24%7Bnot_valid%7D\""
        ),
        "unexpected body:\n{}",
        res.yaml
    );
    assert_eq!(res.required_env_vars, vec!["MY_CLIENT_SECRET".to_string()]);
}

#[test]
fn postman_raw_url_sensitive_query_omits_unused_env_var_and_obj_query_escapes_ampersand() {
    let raw_only = r#"{
          "info": { "name": "Raw Sensitive Query" },
          "item": [
            {
              "name": "Raw Object URL",
              "request": {
                "method": "GET",
                "url": {
                  "raw": "https://api.example.com/search?token={{ api_secret }}"
                }
              }
            },
            {
              "name": "Raw String URL",
              "request": {
                "method": "GET",
                "url": "https://api.example.com/items?api_key={{ custom_key_secret }}"
              }
            },
            {
              "name": "Structured Query With Ampersand",
              "request": {
                "method": "GET",
                "url": {
                  "protocol": "https",
                  "host": ["api", "example", "com"],
                  "path": ["items"],
                  "query": [
                    { "key": "filter", "value": "a&token=injected_literal" }
                  ]
                }
              }
            }
          ]
        }"#;

    let res = import_postman_str(raw_only).expect("import should succeed");
    assert!(
        res.yaml.contains("get: \"/search?token=${TOKEN}\""),
        "expected sensitive query rewritten to ${{TOKEN}}:\n{}",
        res.yaml
    );
    assert!(
        res.yaml.contains("get: \"/items?api_key=${API_KEY}\""),
        "expected sensitive query rewritten to ${{API_KEY}}:\n{}",
        res.yaml
    );
    assert!(
        res.yaml
            .contains("get: \"/items?filter=a%26token=injected_literal\""),
        "expected ampersand in structured query value to be escaped:\n{}",
        res.yaml
    );
    assert_eq!(
        res.required_env_vars,
        vec!["API_KEY".to_string(), "TOKEN".to_string()]
    );

    let reused_elsewhere = r#"{
          "info": { "name": "Raw Reused Env" },
          "item": [
            {
              "name": "Host And Query Share Secret",
              "request": {
                "method": "GET",
                "url": {
                  "raw": "https://{{ api_secret }}.example.com/search?other={{ path_secret }}&token={{ api_secret }}"
                }
              }
            }
          ]
        }"#;
    let reused_res = import_postman_str(reused_elsewhere).expect("import should succeed");
    assert_eq!(
        reused_res.required_env_vars,
        vec![
            "API_SECRET".to_string(),
            "PATH_SECRET".to_string(),
            "TOKEN".to_string(),
        ]
    );
}

#[test]
fn postman_structured_query_escapes_hash_and_preserves_trailing_params_and_env_vars() {
    let collection = r#"{
          "info": { "name": "Structured Query Hash" },
          "variable": [
            { "key": "tag", "value": "v1#alpha" }
          ],
          "item": [
            {
              "name": "Query With Hash",
              "request": {
                "method": "GET",
                "url": {
                  "protocol": "https",
                  "host": ["api", "example", "com"],
                  "path": ["items"],
                  "query": [
                    { "key": "q#key", "value": "{{tag}}" },
                    { "key": "filter", "value": "{{dynamic_filter}}" },
                    { "key": "token", "value": "secret#value" },
                    { "key": "page", "value": "2" }
                  ]
                }
              }
            }
          ]
        }"#;

    let res = import_postman_str(collection).expect("import should succeed");
    assert!(
        res.yaml.contains(
            "get: \"/items?q%23key=v1%23alpha&filter=${DYNAMIC_FILTER}&token=${TOKEN}&page=2\""
        ),
        "expected # escaped to %23, ${{DYNAMIC_FILTER}} preserved, and trailing params kept:\n{}",
        res.yaml
    );
    assert!(
        !res.yaml.contains("secret#value"),
        "sensitive query value must be redacted"
    );
    assert_eq!(
        res.required_env_vars,
        vec!["DYNAMIC_FILTER".to_string(), "TOKEN".to_string()]
    );

    config::validate_str_with_env(
        &res.yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated YAML must pass validation");
}

#[test]
fn postman_import_file_enforces_size_cap_and_allows_valid_file() {
    let dir = std::env::temp_dir().join(format!("loadbench_postman_cap_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let big = dir.join("big.json");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(crate::common::MAX_IMPORTER_FILE_BYTES + 1)
        .unwrap();
    let err = import_postman_file(&big).unwrap_err();
    assert!(err.to_string().contains("maximum size"), "{err}");

    let ok = dir.join("ok.json");
    std::fs::write(
        &ok,
        r#"{"info":{"name":"t"},"item":[{"name":"ping","request":{"method":"GET","url":"https://api.example.com/ping"}}]}"#,
    )
    .unwrap();
    assert_eq!(import_postman_file(&ok).unwrap().imported_steps, 1);

    let _ = std::fs::remove_dir_all(&dir);
}
