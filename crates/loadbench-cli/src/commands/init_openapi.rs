//! `loadbench init --from-openapi <spec.yaml|json>` CLI handler.

use std::path::Path;
use std::process::ExitCode;

use loadbench_core::importers::openapi;

use super::init_har::finalize_imported_yaml;

/// Execute `loadbench init --from-openapi <spec.yaml|json> [-o loadbench.yaml]`.
pub fn run_init_from_openapi(openapi_path: &Path, output: Option<&Path>) -> ExitCode {
    let result = match openapi::import_openapi_file(openapi_path) {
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
    fn cli_init_from_openapi_yaml_and_json_write_valid_schema_files() {
        let dir = std::env::temp_dir();

        let yaml_spec_path = dir.join("loadbench_test_spec.yaml");
        let yaml_out_path = dir.join("loadbench_test_from_openapi_yaml.yaml");
        let yaml_spec = r#"
openapi: "3.0.3"
info:
  title: Users API
  version: "1.0.0"
servers:
  - url: https://users.example.com
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
security:
  - bearerAuth: []
paths:
  /users:
    get:
      operationId: getUsers
      responses:
        "200":
          description: ok
"#;
        std::fs::write(&yaml_spec_path, yaml_spec).unwrap();
        assert_eq!(
            run_init_from_openapi(&yaml_spec_path, Some(&yaml_out_path)),
            ExitCode::SUCCESS
        );
        let yaml_content = std::fs::read_to_string(&yaml_out_path).unwrap();
        assert!(yaml_content.contains("Bearer ${AUTH_TOKEN}"));
        config::validate_file_with_env(
            &yaml_out_path,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("YAML-imported OpenAPI config must validate");

        let json_spec_path = dir.join("loadbench_test_spec.json");
        let json_out_path = dir.join("loadbench_test_from_openapi_json.yaml");
        let json_spec = r#"{
  "openapi": "3.1.0",
  "info": { "title": "Tokens API", "version": "1.0.0" },
  "servers": [{ "url": "https://tokens.example.com" }],
  "components": {
    "securitySchemes": {
      "apiKeyAuth": {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-Key"
      }
    }
  },
  "security": [{ "apiKeyAuth": [] }],
  "paths": {
    "/tokens": {
      "post": {
        "operationId": "createToken",
        "requestBody": {
          "content": {
            "application/json": {
              "example": { "scope": "read" }
            }
          }
        }
      }
    }
  }
}"#;
        std::fs::write(&json_spec_path, json_spec).unwrap();
        assert_eq!(
            run_init_from_openapi(&json_spec_path, Some(&json_out_path)),
            ExitCode::SUCCESS
        );
        let json_content = std::fs::read_to_string(&json_out_path).unwrap();
        assert!(json_content.contains("\"${API_KEY}\""));
        assert!(json_content.contains("\"scope\": \"read\""));
        config::validate_file_with_env(
            &json_out_path,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("JSON-imported OpenAPI config must validate");

        let _ = std::fs::remove_file(yaml_spec_path);
        let _ = std::fs::remove_file(yaml_out_path);
        let _ = std::fs::remove_file(json_spec_path);
        let _ = std::fs::remove_file(json_out_path);
    }
}
