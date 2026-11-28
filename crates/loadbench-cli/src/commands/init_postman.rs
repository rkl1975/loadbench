//! `loadbench init --from-postman <collection.json>` CLI handler.

use std::path::Path;
use std::process::ExitCode;

use loadbench_core::importers::postman;

use super::init_har::finalize_imported_yaml;

/// Execute `loadbench init --from-postman <collection.json> [-o loadbench.yaml]`.
pub fn run_init_from_postman(postman_path: &Path, output: Option<&Path>) -> ExitCode {
    let result = match postman::import_postman_file(postman_path) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    finalize_imported_yaml(&result.yaml, &result.required_env_vars, output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use loadbench_core::config::{self, EnvOptions, ProcessEnv};

    #[test]
    fn cli_init_from_postman_writes_valid_schema_file() {
        let dir = std::env::temp_dir();
        let postman_path = dir.join("loadbench_test_collection.json");
        let out_path = dir.join("loadbench_test_from_postman.yaml");

        let collection_json = r#"{
          "info": {
            "name": "GraphQL & REST Demo",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
          },
          "auth": {
            "type": "bearer",
            "bearer": [{ "key": "token", "value": "cli_pm_secret_777" }]
          },
          "item": [
            {
              "name": "Queries",
              "item": [
                {
                  "name": "Fetch User",
                  "request": {
                    "method": "POST",
                    "url": "https://api.example.com/graphql",
                    "body": {
                      "mode": "graphql",
                      "graphql": {
                        "query": "query FetchUser($id: ID!) { user(id: $id) { id email } }",
                        "variables": "{\"id\": \"u_123\"}"
                      }
                    }
                  }
                }
              ]
            }
          ]
        }"#;
        std::fs::write(&postman_path, collection_json).unwrap();

        assert_eq!(
            run_init_from_postman(&postman_path, Some(&out_path)),
            ExitCode::SUCCESS
        );
        let content = std::fs::read_to_string(&out_path).unwrap();
        assert!(content.contains("Bearer ${AUTH_TOKEN}"));
        assert!(content.contains("\"operationName\": \"FetchUser\""));
        assert!(content.contains("\"id\": \"u_123\""));
        assert!(!content.contains("cli_pm_secret_777"));

        config::validate_file_with_env(
            &out_path,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("generated Postman YAML must validate");

        let _ = std::fs::remove_file(postman_path);
        let _ = std::fs::remove_file(out_path);
    }
}
