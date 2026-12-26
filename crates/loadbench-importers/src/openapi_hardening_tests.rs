//! Regression tests for `#339`: fail closed on unresolved OpenAPI security-scheme `$ref`
//! values instead of silently emitting YAML with authentication omitted.

use super::*;

#[test]
fn unresolved_local_security_scheme_ref_returns_error_naming_scheme_and_operation() {
    let spec = r##"
openapi: "3.0.3"
info: { title: Missing Local Auth, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    bearerAuth:
      $ref: "#/components/securitySchemes/doesNotExist"
paths:
  /orders:
    get:
      operationId: listOrders
      security:
        - bearerAuth: []
      responses:
        "200": { description: ok }
"##;

    let err = import_openapi_str(spec).unwrap_err().to_string();
    assert!(err.contains("bearerAuth"), "missing scheme name: {err}");
    assert!(err.contains("listorders"), "missing step name: {err}");
    assert!(err.contains("/orders"), "missing route path: {err}");
    assert!(
        err.contains("#/components/securitySchemes/doesNotExist"),
        "missing unresolved pointer: {err}"
    );
}

#[test]
fn external_file_and_url_security_scheme_refs_are_rejected_without_network() {
    for external_ref in [
        "./shared-auth.yaml#/components/securitySchemes/bearer",
        "https://example.invalid/auth.yaml#/bearer",
    ] {
        let spec = format!(
            r#"
openapi: "3.0.3"
info: {{ title: External Auth, version: "1.0" }}
servers: [{{ url: https://api.example.com }}]
components:
  securitySchemes:
    extBearer:
      $ref: "{external_ref}"
paths:
  /items:
    post:
      operationId: createItem
      security:
        - extBearer: []
      responses:
        "201": {{ description: created }}
"#
        );

        let err = import_openapi_str(&spec).unwrap_err().to_string();
        assert!(err.contains("extBearer"), "{err}");
        assert!(err.contains("createitem"), "{err}");
        assert!(err.contains("/items"), "{err}");
        assert!(err.contains("external"), "{err}");
    }
}

#[test]
fn cyclic_security_scheme_ref_is_rejected() {
    let spec = r##"
openapi: "3.0.3"
info: { title: Cyclic Auth, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    schemeA:
      $ref: "#/components/securitySchemes/schemeB"
    schemeB:
      $ref: "#/components/securitySchemes/schemeA"
paths:
  /loop:
    get:
      operationId: hitLoop
      security:
        - schemeA: []
      responses:
        "200": { description: ok }
"##;

    let err = import_openapi_str(spec).unwrap_err().to_string();
    assert!(err.contains("schemeA"), "{err}");
    assert!(err.contains("cyclic"), "{err}");
}

#[test]
fn operation_requiring_undefined_or_composite_broken_security_scheme_fails() {
    let undefined_spec = r#"
openapi: "3.0.3"
info: { title: Undefined Scheme, version: "1.0" }
servers: [{ url: https://api.example.com }]
paths:
  /secret:
    get:
      operationId: getSecret
      security:
        - missingScheme: []
      responses:
        "200": { description: ok }
"#;
    let err = import_openapi_str(undefined_spec).unwrap_err().to_string();
    assert!(err.contains("missingScheme"), "{err}");
    assert!(err.contains("getsecret"), "{err}");

    let composite_spec = r##"
openapi: "3.0.3"
info: { title: Composite Broken Auth, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    brokenRef:
      $ref: "#/components/securitySchemes/missing"
paths:
  /admin:
    delete:
      operationId: purgeAll
      security:
        - bearerAuth: []
          brokenRef: []
      responses:
        "204": { description: ok }
"##;
    let err = import_openapi_str(composite_spec).unwrap_err().to_string();
    assert!(err.contains("brokenRef"), "{err}");
    assert!(err.contains("purgeall"), "{err}");
}

#[test]
fn omitted_security_rejects_unresolved_component_while_opt_out_and_local_alias_succeed() {
    let omitted_spec = r##"
openapi: "3.0.3"
info: { title: Omitted Security, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    brokenFallback:
      $ref: "#/components/securitySchemes/missing"
paths:
  /ping:
    get:
      operationId: ping
      responses:
        "200": { description: ok }
"##;
    let err = import_openapi_str(omitted_spec).unwrap_err().to_string();
    assert!(err.contains("brokenFallback"), "{err}");
    assert!(err.contains("ping"), "{err}");

    let valid_spec = r##"
openapi: "3.0.3"
info: { title: Alias + Public Opt-Out, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    realBearer:
      type: http
      scheme: bearer
    aliasBearer:
      $ref: "#/components/securitySchemes/realBearer"
    unusedBroken:
      $ref: "./external-unused.yaml#/bearer"
paths:
  /public:
    get:
      operationId: getPublic
      security: []
      responses:
        "200": { description: ok }
  /private:
    get:
      operationId: getPrivate
      security:
        - aliasBearer: []
      responses:
        "200": { description: ok }
"##;
    let res = import_openapi_str(valid_spec).expect("public opt-out + valid local alias must pass");
    assert_eq!(res.imported_steps, 2);
    assert!(res.yaml.contains("Bearer ${AUTH_TOKEN}"));
    assert_eq!(res.required_env_vars, vec!["AUTH_TOKEN".to_string()]);
}

#[test]
fn fallback_or_composite_branches_with_undefined_schemes_are_rejected() {
    let fallback_spec = r#"
openapi: "3.0.3"
info: { title: Fallback Undefined Scheme, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    oauth2Flow:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: https://auth.example.com/token
          scopes: {}
paths:
  /events:
    get:
      operationId: listEvents
      security:
        - oauth2Flow: []
        - undefinedScheme: []
      responses:
        "200": { description: ok }
"#;
    let err = import_openapi_str(fallback_spec).unwrap_err().to_string();
    assert!(err.contains("undefinedScheme"), "{err}");
    assert!(err.contains("listevents"), "{err}");
    assert!(err.contains("/events"), "{err}");

    let composite_or_spec = r#"
openapi: "3.0.3"
info: { title: Composite Fallback Undefined, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    apiKeyAuth:
      type: apiKey
      in: header
      name: X-Api-Key
paths:
  /audit:
    post:
      operationId: writeAudit
      security:
        - bearerAuth: []
          undefinedScheme: []
        - apiKeyAuth: []
      responses:
        "200": { description: ok }
"#;
    let err = import_openapi_str(composite_or_spec)
        .unwrap_err()
        .to_string();
    assert!(err.contains("undefinedScheme"), "{err}");
    assert!(err.contains("writeaudit"), "{err}");
    assert!(err.contains("/audit"), "{err}");
}

#[test]
fn non_string_and_depth_exceeded_refs_and_root_inheritance_behave_safely() {
    let non_string_spec = r#"
openapi: "3.0.3"
info: { title: Non-string Ref, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    badType:
      $ref: 123
paths:
  /check:
    get:
      operationId: runCheck
      security:
        - badType: []
      responses:
        "200": { description: ok }
"#;
    let err = import_openapi_str(non_string_spec).unwrap_err().to_string();
    assert!(err.contains("badType"), "{err}");
    assert!(err.contains("runcheck"), "{err}");
    assert!(err.contains("non-string"), "{err}");

    let deep_spec = r##"
openapi: "3.0.3"
info: { title: Deep Ref Chain, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    s0: { $ref: "#/components/securitySchemes/s1" }
    s1: { $ref: "#/components/securitySchemes/s2" }
    s2: { $ref: "#/components/securitySchemes/s3" }
    s3: { $ref: "#/components/securitySchemes/s4" }
    s4: { $ref: "#/components/securitySchemes/s5" }
    s5: { $ref: "#/components/securitySchemes/s6" }
    s6: { $ref: "#/components/securitySchemes/s7" }
    s7: { $ref: "#/components/securitySchemes/s8" }
    s8: { $ref: "#/components/securitySchemes/s9" }
    s9: { type: http, scheme: bearer }
paths:
  /deep:
    get:
      operationId: getDeep
      security:
        - s0: []
      responses:
        "200": { description: ok }
"##;
    let err = import_openapi_str(deep_spec).unwrap_err().to_string();
    assert!(err.contains("s0"), "{err}");
    assert!(err.contains("getdeep"), "{err}");
    assert!(err.contains("depth"), "{err}");

    let root_inherited_spec = r##"
openapi: "3.0.3"
info: { title: Root Inherited Broken, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    rootBroken:
      $ref: "#/components/securitySchemes/missingRoot"
security:
  - rootBroken: []
paths:
  /inherited:
    get:
      operationId: getInherited
      responses:
        "200": { description: ok }
"##;
    let err = import_openapi_str(root_inherited_spec)
        .unwrap_err()
        .to_string();
    assert!(err.contains("rootBroken"), "{err}");
    assert!(err.contains("getinherited"), "{err}");

    let root_overridden_spec = r##"
openapi: "3.0.3"
info: { title: Root Overridden Opt-Out, version: "1.0" }
servers: [{ url: https://api.example.com }]
components:
  securitySchemes:
    rootBroken:
      $ref: "#/components/securitySchemes/missingRoot"
security:
  - rootBroken: []
paths:
  /health:
    get:
      operationId: getHealth
      security: []
      responses:
        "200": { description: ok }
"##;
    let res = import_openapi_str(root_overridden_spec)
        .expect("operation security: [] should override broken root security");
    assert_eq!(res.imported_steps, 1);
}

#[test]
fn yaml_parser_enforces_size_cap_doc_count_and_non_string_keys() {
    let oversized = "a".repeat(loadbench_core::config::MAX_YAML_BYTES + 1);
    let err = import_openapi_str(&oversized).unwrap_err();
    assert!(
        matches!(err, OpenApiImportError::Yaml(ref msg) if msg.contains("maximum size")),
        "{err}"
    );

    let oversized_json = format!(
        "{{\"x\":\"{}\"}}",
        "a".repeat(loadbench_core::config::MAX_YAML_BYTES + 1)
    );
    let err = import_openapi_str(&oversized_json).unwrap_err();
    assert!(
        matches!(err, OpenApiImportError::InvalidSpec(ref msg) if msg.contains("maximum size")),
        "{err}"
    );

    let dir = std::env::temp_dir().join(format!("loadbench_openapi_cap_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let big = dir.join("big.json");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(loadbench_core::config::MAX_YAML_BYTES as u64 + 1)
        .unwrap();
    let err = import_openapi_file(&big).unwrap_err();
    assert!(err.to_string().contains("maximum size"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);

    let multi_doc = "openapi: '3.0.3'\n---\nopenapi: '3.0.3'\n";
    let err = import_openapi_str(multi_doc).unwrap_err();
    assert!(
        matches!(err, OpenApiImportError::Yaml(ref msg) if msg == "expected exactly 1 YAML document, found 2"),
        "{err}"
    );

    let dup_cross_type = r#"
openapi: "3.0.3"
info: { title: Dup Keys, version: "1.0" }
servers: [{ url: https://api.example.com }]
paths:
  /ping:
    get:
      responses:
        200: { description: int key }
        "200": { description: str key }
"#;
    let err = import_openapi_str(dup_cross_type).unwrap_err();
    assert!(
        matches!(err, OpenApiImportError::Yaml(ref msg) if msg.contains("duplicate")),
        "{err}"
    );

    let non_string_keys = r#"
openapi: "3.0.3"
info: { title: Non String Keys, version: "1.0" }
servers: [{ url: https://api.example.com }]
paths:
  /ping:
    get:
      operationId: ping
      responses:
        200: { description: ok }
        true: { description: bool key }
"#;
    let res = import_openapi_str(non_string_keys).expect("int/bool YAML keys stay allowed");
    assert_eq!(res.imported_steps, 1);
}
