use super::*;
use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use security::append_cookie_header;

#[test]
fn openapi_yaml_30_imports_multi_step_and_security_schemes() {
    let spec = r#"
openapi: "3.0.3"
info:
  title: Orders API
  version: "1.0"
servers:
  - url: https://api.example.com/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    apiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
    basicAuth:
      type: http
      scheme: basic
security:
  - bearerAuth: []
    apiKeyAuth: []
paths:
  /orders:
    get:
      operationId: listOrders
      responses:
        "200":
          description: ok
    post:
      operationId: createOrder
      requestBody:
        required: true
        content:
          application/json:
            example:
              item: widget
              qty: 2
      responses:
        "201":
          description: created
  /admin/audit:
    delete:
      operationId: purgeAudit
      security:
        - basicAuth: []
      responses:
        "204":
          description: deleted
"#;

    let res = import_openapi_str(spec).expect("OpenAPI YAML import should succeed");
    assert_eq!(res.imported_steps, 3);
    assert!(res.yaml.contains("target: \"https://api.example.com\""));
    assert!(res.yaml.contains("allow_hosts: [\"api.example.com\"]"));
    assert!(res.yaml.contains("get: \"/v1/orders\""));
    assert!(res.yaml.contains("post: \"/v1/orders\""));
    assert!(res.yaml.contains("delete: \"/v1/admin/audit\""));
    assert!(res.yaml.contains("Bearer ${AUTH_TOKEN}"));
    assert!(res.yaml.contains("Basic ${BASIC_AUTH}"));
    assert!(res.yaml.contains("\"${API_KEY}\""));
    assert!(res.yaml.contains("\"item\": \"widget\""));
    assert!(res.yaml.contains("\"qty\": 2"));
    assert_eq!(
        res.required_env_vars,
        vec![
            "API_KEY".to_string(),
            "AUTH_TOKEN".to_string(),
            "BASIC_AUTH".to_string(),
        ]
    );

    let validated = config::validate_str_with_env(
        &res.yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated YAML must pass schema validation with unresolved env");
    assert!(validated.has_unresolved_env);
}

#[test]
fn openapi_json_31_imports_put_patch_and_query_apikey() {
    let spec = r##"{
  "openapi": "3.1.0",
  "info": { "title": "Inventory", "version": "2.0" },
  "servers": [{ "url": "https://inv.example.org" }],
  "components": {
    "securitySchemes": {
      "queryKey": {
        "type": "apiKey",
        "in": "query",
        "name": "api_key"
      }
    },
    "schemas": {
      "ItemPatch": {
        "type": "object",
        "properties": {
          "stock": { "type": "integer", "example": 42 }
        }
      }
    }
  },
  "security": [{ "queryKey": [] }],
  "paths": {
    "/items/{id}": {
      "put": {
        "operationId": "replaceItem",
        "requestBody": {
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/ItemPatch" }
            }
          }
        }
      },
      "patch": {
        "operationId": "updateItem",
        "requestBody": {
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/ItemPatch" }
            }
          }
        }
      }
    }
  }
}"##;

    let res = import_openapi_str(spec).expect("OpenAPI JSON import should succeed");
    assert_eq!(res.imported_steps, 2);
    assert!(res.yaml.contains("target: \"https://inv.example.org\""));
    assert!(
        res.yaml
            .contains("put: \"/items/{{id}}?api_key=${API_KEY}\"")
    );
    assert!(
        res.yaml
            .contains("patch: \"/items/{{id}}?api_key=${API_KEY}\"")
    );
    assert!(res.yaml.contains("\"stock\": 42"));
    assert_eq!(res.required_env_vars, vec!["API_KEY".to_string()]);

    let validated = config::validate_str_with_env(
        &res.yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated YAML must pass schema validation");
    if let Some(spec) = validated.spec {
        for (sc_idx, sc) in spec.scenarios.iter().enumerate() {
            for (st_idx, st) in sc.steps.iter().enumerate() {
                loadbench_core::engine::CompiledStep::compile(
                    st,
                    st_idx,
                    &format!("/scenarios/{sc_idx}/steps/{st_idx}"),
                )
                .expect("imported OpenAPI step must compile as CompiledStep");
            }
        }
    }
}

#[test]
fn openapi_rejects_unsupported_version_and_empty_paths() {
    let swagger2 = r#"swagger: "2.0""#;
    let err = import_openapi_str(swagger2).unwrap_err();
    assert!(matches!(err, OpenApiImportError::InvalidSpec(_)));

    let old_openapi = r#"openapi: "2.0.0""#;
    let err = import_openapi_str(old_openapi).unwrap_err();
    assert!(matches!(err, OpenApiImportError::UnsupportedVersion(_)));

    let empty_paths = r#"
openapi: "3.0.0"
info:
  title: Empty
  version: "1.0"
paths: {}
"#;
    let err = import_openapi_str(empty_paths).unwrap_err();
    assert!(matches!(err, OpenApiImportError::NoOperations));
}

#[test]
fn openapi_sanitizes_and_deduplicates_operation_ids_and_resolves_path_params() {
    let spec = r#"
openapi: "3.0.3"
info:
  title: Users API
  version: "1.0"
servers:
  - url: https://api.example.com
paths:
  /orgs/{orgId}/items/{itemId}:
    parameters:
      - name: orgId
        in: path
        required: true
        schema:
          type: string
          example: path_org
    get:
      operationId: "Get /Org-Item!"
      parameters:
        - name: orgId
          in: path
          required: true
          example: op_org
      responses:
        "200":
          description: ok
    post:
      operationId: "get_org_item"
      responses:
        "201":
          description: created
    delete:
      operationId: "!!!"
      responses:
        "204":
          description: deleted
"#;

    let res = import_openapi_str(spec).expect("OpenAPI import should succeed");
    assert_eq!(res.imported_steps, 3);
    assert!(res.yaml.contains("- name: \"get_org_item\""));
    assert!(res.yaml.contains("- name: \"get_org_item_2\""));
    assert!(res.yaml.contains("- name: \"step_3\""));
    // Operation-level example overrides path-level example for orgId, while itemId
    // without an example becomes `{{itemId}}` for CompiledTemplate.
    assert!(res.yaml.contains("get: \"/orgs/op_org/items/{{itemId}}\""));
    assert!(
        res.yaml
            .contains("post: \"/orgs/path_org/items/{{itemId}}\"")
    );
    assert!(
        res.yaml
            .contains("delete: \"/orgs/path_org/items/{{itemId}}\"")
    );

    let validated = config::validate_str_with_env(&res.yaml, &ProcessEnv, EnvOptions::default())
        .expect("generated YAML must validate");
    let spec = validated.spec.expect("spec must deserialize");
    let compiled = loadbench_core::engine::CompiledStep::compile(
        &spec.scenarios[0].steps[0],
        0,
        "/scenarios/0/steps/0",
    )
    .expect("step with {{itemId}} must compile");
    let mut ctx = loadbench_core::feeders::TemplateContext::new();
    ctx.insert("itemId", "item_99");
    let (_, rendered_url) = compiled
        .render_request(&spec.target, &ctx)
        .expect("rendered step URL must succeed");
    assert_eq!(
        rendered_url,
        "https://api.example.com/orgs/op_org/items/item_99"
    );
}

#[test]
fn openapi_selects_supported_security_and_appends_multiple_cookie_schemes() {
    let spec = r#"
openapi: "3.0.3"
info:
  title: Auth Matrix
  version: "1.0"
servers:
  - url: https://auth.example.com
components:
  securitySchemes:
    oauth2Flow:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: https://auth.example.com/token
          scopes: {}
    bearerAuth:
      type: http
      scheme: bearer
    sessionCookie:
      type: apiKey
      in: cookie
      name: sid
    csrfCookie:
      type: apiKey
      in: cookie
      name: csrf_token
paths:
  /public:
    get:
      operationId: getPublic
      security:
        - {}
      responses:
        "200":
          description: ok
  /fallback-bearer:
    get:
      operationId: getFallbackBearer
      security:
        - {}
        - oauth2Flow: []
        - bearerAuth: []
      responses:
        "200":
          description: ok
  /cookies:
    get:
      operationId: getWithCookies
      security:
        - sessionCookie: []
          csrfCookie: []
      responses:
        "200":
          description: ok
"#;

    let res = import_openapi_str(spec).expect("OpenAPI import should succeed");
    assert_eq!(res.imported_steps, 3);
    assert!(res.yaml.contains("Bearer ${AUTH_TOKEN}"));
    assert!(
        res.yaml
            .contains("\"Cookie\": \"csrf_token=${CSRF_TOKEN}; sid=${SID}\"")
    );
    assert_eq!(
        res.required_env_vars,
        vec![
            "AUTH_TOKEN".to_string(),
            "CSRF_TOKEN".to_string(),
            "SID".to_string(),
        ]
    );

    let validated = config::validate_str_with_env(
        &res.yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated YAML must validate");
    let parsed = validated.spec.expect("spec must deserialize");
    let step_by_name = |name: &str| {
        parsed.scenarios[0]
            .steps
            .iter()
            .find(|s| s.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("missing step '{name}'"))
    };
    assert!(step_by_name("getpublic").headers.is_empty());
    assert_eq!(
        step_by_name("getfallbackbearer")
            .headers
            .get("Authorization")
            .map(String::as_str),
        Some("Bearer ${AUTH_TOKEN}")
    );
    assert_eq!(
        step_by_name("getwithcookies")
            .headers
            .get("Cookie")
            .map(String::as_str),
        Some("csrf_token=${CSRF_TOKEN}; sid=${SID}")
    );

    let mut cookie_headers = vec![("cookie".to_string(), "sid=${SID}".to_string())];
    append_cookie_header(
        &mut cookie_headers,
        "sid=${SID}; csrf_token=${CSRF_TOKEN}".to_string(),
    );
    append_cookie_header(&mut cookie_headers, "csrf_token=${CSRF_TOKEN}".to_string());
    assert_eq!(cookie_headers.len(), 1);
    assert_eq!(cookie_headers[0].1, "sid=${SID}; csrf_token=${CSRF_TOKEN}");
}

#[test]
fn openapi_merges_api_key_cookies_with_cookie_header_parameter() {
    let spec = r#"
openapi: "3.0.3"
info:
  title: Cookie Merge API
  version: "1.0"
servers:
  - url: https://auth.example.com
components:
  securitySchemes:
    sidCookie:
      type: apiKey
      in: cookie
      name: sid
    csrfCookie:
      type: apiKey
      in: cookie
      name: csrf
paths:
  /multi-cookie-with-header-cookie:
    get:
      operationId: multiCookieWithHeaderCookie
      security:
        - sidCookie: []
          csrfCookie: []
      parameters:
        - name: Cookie
          in: header
          required: true
          example: "pre=1"
      responses:
        "200":
          description: ok
"#;

    let res = import_openapi_str(spec).expect("OpenAPI import should succeed");
    assert_eq!(res.imported_steps, 1);
    assert!(
        res.yaml
            .contains("\"Cookie\": \"csrf=${CSRF}; sid=${SID}; ${COOKIE}\""),
        "expected ApiKeyCookie pairs merged with header Cookie param:\n{}",
        res.yaml
    );
    assert_eq!(
        res.required_env_vars,
        vec!["COOKIE".to_string(), "CSRF".to_string(), "SID".to_string(),]
    );

    let validated = config::validate_str_with_env(
        &res.yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated YAML must validate");
    assert!(validated.has_unresolved_env);
    let parsed = validated.spec.expect("spec must deserialize");
    assert_eq!(
        parsed.scenarios[0].steps[0]
            .headers
            .get("Cookie")
            .map(String::as_str),
        Some("csrf=${CSRF}; sid=${SID}; ${COOKIE}")
    );
}

#[test]
fn append_cookie_header_deduplicates_intra_call_pairs_when_empty() {
    let mut headers = Vec::new();
    append_cookie_header(&mut headers, "a=1; b=2; a=1; ; b=2".to_string());
    assert_eq!(
        headers,
        vec![("Cookie".to_string(), "a=1; b=2".to_string())]
    );
}
