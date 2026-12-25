use super::*;
use loadbench_core::config::{self, EnvOptions};

#[test]
fn builds_graphql_payload_with_query_operation_and_variables() {
    let query = "query GetUser($id: ID!) { user(id: $id) { id name } }";
    let vars = r#"{"id": "user_42"}"#;
    let payload = build_graphql_payload(query, Some(vars), None).expect("valid payload");

    assert_eq!(payload["query"], query);
    assert_eq!(payload["operationName"], "GetUser");
    assert_eq!(payload["variables"]["id"], "user_42");
}

#[test]
fn builds_graphql_mutation_payload_without_variables() {
    let mutation = "mutation CreateItem { createItem(name: \"x\") { id } }";
    let payload = build_graphql_payload(mutation, None, Some("CreateItem")).unwrap();

    assert_eq!(payload["query"], mutation);
    assert_eq!(payload["operationName"], "CreateItem");
    assert!(payload.get("variables").is_none());
}

fn assert_valid(yaml: &str) -> config::Spec {
    let env = std::collections::HashMap::from([(
        "GRAPHQL_TARGET".to_string(),
        "https://api.example.com".to_string(),
    )]);
    config::validate_str_with_env(
        yaml,
        &env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("generated YAML must validate")
    .spec
    .expect("typed spec")
}

#[test]
fn sdl_import_is_multi_operation_and_never_runs_mutations_by_default() {
    let schema = GraphQlSchema::from_sdl(
        "type Query { ping: String user(id: ID!): User } type User { id: ID! } type Mutation { wipe: Boolean } type Subscription { tick: Int }",
    )
    .unwrap();
    let headers = [
        (
            "Authorization".to_string(),
            format!("{} sekret-1", "Bearer"),
        ),
        ("X-Tenant-Token".to_string(), "sekret-2".to_string()),
    ];
    let res = import_graphql_schema(&schema, None, &headers).unwrap();
    assert!(!res.yaml.contains("sekret"));
    assert_eq!(
        res.required_env_vars,
        ["AUTH_TOKEN", "GRAPHQL_TARGET", "X_TENANT_TOKEN"]
    );
    let spec = assert_valid(&res.yaml);
    assert_eq!(spec.scenarios[0].steps.len(), 2);
    assert_eq!(spec.scenarios[1].weight, Some(0));
    assert_eq!(
        spec.scenarios[0].steps[1].json.as_ref().unwrap()["variables"]["id"],
        "1"
    );
    assert!(res.yaml.contains("1 subscription(s) not imported"));
}

#[test]
fn mutation_only_schema_is_rejected_by_import_graphql_schema() {
    use super::super::graphql_schema::{Field, TypeDef, TypeRef};

    let mut types = std::collections::BTreeMap::new();
    types.insert(
        "Mutation".to_string(),
        TypeDef::Fields(vec![Field {
            name: "wipe".to_string(),
            args: Vec::new(),
            ty: TypeRef::Named("Boolean".to_string()),
        }]),
    );
    let schema = GraphQlSchema {
        query_type: None,
        mutation_type: Some("Mutation".to_string()),
        subscription_type: None,
        types,
    };
    let err = import_graphql_schema(&schema, None, &[]).unwrap_err();
    assert!(
        matches!(err, GraphQlImportError::InvalidSchema(_)),
        "{err:?}"
    );
    assert!(GraphQlSchema::from_sdl("type Mutation { wipe: Boolean }").is_err());
}

#[test]
fn endpoint_credentials_are_never_written() {
    let schema = GraphQlSchema::from_sdl("type Query { ping: String }").unwrap();
    let url = "https://user:pw-secret@api.example.com:8443/graphql?token=q-secret";
    let res = import_graphql_schema(&schema, Some(url), &[]).unwrap();
    assert!(!res.yaml.contains("secret"), "{}", res.yaml);
    for (query, var) in [
        ("session_token=s1", "SESSION_TOKEN"),
        ("x-api-key=s2", "X_API_KEY"),
        ("password=s3", "PASSWORD"),
    ] {
        let url = format!("https://api.example.com/graphql?{query}&page=2");
        let res = import_graphql_schema(&schema, Some(&url), &[]).unwrap();
        assert!(!res.yaml.contains("=s"), "{}", res.yaml);
        assert!(res.yaml.contains("&page=2") && res.required_env_vars.contains(&var.to_string()));
    }
    let spec = config::validate_str(&res.yaml).unwrap().value;
    assert_eq!(spec["target"], "https://api.example.com:8443");
}

#[test]
fn huge_schemas_stay_within_yaml_and_cardinality_limits() {
    let fields: String = (0..400).map(|i| format!("f{i}(a: ID!): Int ")).collect();
    let schema = GraphQlSchema::from_sdl(&format!("type Query {{ {fields} }}")).unwrap();
    let res = import_graphql_schema(&schema, Some("https://a.example.com/gql"), &[]).unwrap();
    assert!(res.yaml.contains("300 of 400 operations omitted"));
    let spec = assert_valid(&res.yaml);
    assert_eq!(spec.scenarios[0].steps.len(), MAX_SCAFFOLDED_OPERATIONS);
    assert_eq!(spec.safety.allow_hosts, ["a.example.com"]);
}

#[test]
fn rejects_empty_query_and_non_object_variables() {
    assert_eq!(
        build_graphql_payload("   ", None, None),
        Err(GraphQlImportError::EmptyQuery)
    );
    assert_eq!(
        build_graphql_payload("{ ping }", Some("[1, 2]"), None),
        Err(GraphQlImportError::VariablesNotObject)
    );
    assert!(matches!(
        build_graphql_payload("{ ping }", Some("{bad"), None),
        Err(GraphQlImportError::InvalidVariables(_))
    ));
}
