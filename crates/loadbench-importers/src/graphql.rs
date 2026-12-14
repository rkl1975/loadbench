//! GraphQL query/mutation + variables JSON payload builder and `loadbench.yaml` importer helper.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::{Map, Value};
use thiserror::Error;

use super::common::{
    ImportedBody, ImportedScenario, ImportedStep, collect_env_vars, render_http_spec,
    rewrite_query_secrets, rewrite_secret_header, strip_userinfo, unique_name,
};
use super::curl::{
    CurlImportError, HttpMethod, build_path_and_query, parse_url, rewrite_sensitive_header,
    upsert_header, write_yaml_value, yaml_quote,
};
use super::graphql_schema::{GraphQlSchema, MAX_SCHEMA_BYTES, RootOperation};

/// Errors returned when building a GraphQL payload or importing a GraphQL operation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GraphQlImportError {
    #[error("GraphQL query must not be empty")]
    EmptyQuery,
    #[error("invalid GraphQL variables JSON: {0}")]
    InvalidVariables(String),
    #[error("GraphQL variables must be a JSON object")]
    VariablesNotObject,
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, &'static str),
    #[error("invalid GraphQL schema: {0}")]
    InvalidSchema(String),
    #[error("failed to read GraphQL schema '{path}': {reason}")]
    Io { path: String, reason: String },
    #[error("GraphQL introspection failed: {0}")]
    Introspection(String),
}

impl From<CurlImportError> for GraphQlImportError {
    fn from(err: CurlImportError) -> Self {
        match err {
            CurlImportError::InvalidUrl(u, msg) => Self::InvalidUrl(u, msg),
            CurlImportError::MissingUrl => {
                Self::InvalidUrl(String::new(), "missing GraphQL endpoint URL")
            }
            _ => Self::EmptyQuery,
        }
    }
}

/// Result of importing a GraphQL operation into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphQlImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
}

/// Build a standard GraphQL JSON request body (`{"query": ..., "operationName"?: ..., "variables"?: ...}`).
///
/// When `variables_json` is `Some` and non-empty, it must parse as a JSON object.
pub fn build_graphql_payload(
    query: &str,
    variables_json: Option<&str>,
    operation_name: Option<&str>,
) -> Result<Value, GraphQlImportError> {
    let trimmed_query = query.trim();
    if trimmed_query.is_empty() {
        return Err(GraphQlImportError::EmptyQuery);
    }

    let mut body = Map::new();
    body.insert(
        "query".to_string(),
        Value::String(trimmed_query.to_string()),
    );

    let resolved_op = operation_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| infer_operation_name(trimmed_query));
    if let Some(op) = resolved_op {
        body.insert("operationName".to_string(), Value::String(op));
    }

    if let Some(raw_vars) = variables_json.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed: Value = serde_json::from_str(raw_vars)
            .map_err(|err| GraphQlImportError::InvalidVariables(err.to_string()))?;
        if !parsed.is_object() {
            return Err(GraphQlImportError::VariablesNotObject);
        }
        body.insert("variables".to_string(), parsed);
    }

    Ok(Value::Object(body))
}

/// Infer a GraphQL operation name from `query Name`, `mutation Name`, or `subscription Name`.
pub fn infer_operation_name(query: &str) -> Option<String> {
    let trimmed = query.trim_start();
    for keyword in ["query", "mutation", "subscription"] {
        if let Some(rest) = trimmed.strip_prefix(keyword) {
            let after_kw = rest.trim_start();
            if rest.len() == after_kw.len() {
                continue;
            }
            let name: String = after_kw
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

/// Maximum query (and, separately, mutation) operations scaffolded from one schema.
pub const MAX_SCAFFOLDED_OPERATIONS: usize = 100;

/// Standard introspection query limited to what scaffolding needs.
pub const INTROSPECTION_QUERY: &str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { kind name fields(includeDeprecated: false) { name args { ...Input } type { ...Type } } inputFields { ...Input } enumValues(includeDeprecated: false) { name } } } } fragment Input on __InputValue { name defaultValue type { ...Type } } fragment Type on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";

/// Scaffold a multi-operation `loadbench.yaml` from a schema.
///
/// Schemas must define at least one `Query` field. Queries form the default scenario (`weight: 1`
/// by default), while mutations are emitted in a separate scenario with `weight: 0` so an imported
/// spec never changes server state until the user raises its weight. Without `endpoint`, the target
/// is `${GRAPHQL_TARGET}` and operations post to `/graphql`.
pub fn import_graphql_schema(
    schema: &GraphQlSchema,
    endpoint: Option<&str>,
    extra_headers: &[(String, String)],
) -> Result<GraphQlImportResult, GraphQlImportError> {
    if schema.operations(RootOperation::Query).is_empty() {
        return Err(GraphQlImportError::InvalidSchema(
            "schema defines no query fields; mutation-only schemas are not scaffolded into weight: 0-only specs"
                .to_string(),
        ));
    }
    let mut env_vars = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    let (target, path) = match endpoint {
        Some(url) => {
            let parsed = parse_url(url)?;
            let query = parsed
                .query
                .as_deref()
                .map(|q| rewrite_query_secrets(q, &mut env_vars));
            let path = build_path_and_query(&parsed.path, query.as_deref(), None, &mut env_vars);
            hosts.insert(parsed.host);
            (strip_userinfo(&parsed.target), path)
        }
        None => {
            env_vars.insert("GRAPHQL_TARGET".to_string());
            ("${GRAPHQL_TARGET}".to_string(), "/graphql".to_string())
        }
    };
    let mut headers = Vec::new();
    upsert_header(
        &mut headers,
        "Content-Type".to_string(),
        "application/json".to_string(),
    );
    for (name, value) in extra_headers {
        let mut value = value.clone();
        rewrite_secret_header(name, &mut value, &mut env_vars);
        collect_env_vars(&value, &mut env_vars);
        upsert_header(&mut headers, name.clone(), value);
    }

    let mut notes = Vec::new();
    let mut scenarios = Vec::new();
    for (root, name, weight) in [
        (RootOperation::Query, "graphql_queries", None),
        (RootOperation::Mutation, "graphql_mutations", Some(0)),
    ] {
        let operations = schema.operations(root);
        if operations.len() > MAX_SCAFFOLDED_OPERATIONS {
            notes.push(format!(
                "{name}: {} of {} operations omitted",
                operations.len() - MAX_SCAFFOLDED_OPERATIONS,
                operations.len()
            ));
        }
        let mut used = BTreeSet::new();
        let mut steps = Vec::new();
        for op in operations.into_iter().take(MAX_SCAFFOLDED_OPERATIONS) {
            let mut payload = Map::new();
            payload.insert("query".to_string(), Value::String(op.query));
            payload.insert("operationName".to_string(), Value::String(op.name.clone()));
            if let Some(variables) = op.variables {
                payload.insert("variables".to_string(), variables);
            }
            steps.push(ImportedStep {
                name: unique_name(&op.name, "operation", &mut used),
                method: HttpMethod::Post,
                path: path.clone(),
                headers: headers.clone(),
                body: Some(ImportedBody::Json(Value::Object(payload))),
                checks: vec![
                    "status: 200".to_string(),
                    "graphql_no_errors: true".to_string(),
                ],
            });
        }
        if !steps.is_empty() {
            scenarios.push(ImportedScenario {
                name: name.to_string(),
                weight,
                steps,
            });
        }
    }
    if scenarios.iter().any(|s| s.weight == Some(0)) {
        notes.push(
            "graphql_mutations has weight 0 and never runs; raise it to load-test writes"
                .to_string(),
        );
    }
    let subscriptions = schema.operations(RootOperation::Subscription).len();
    if subscriptions > 0 {
        notes.push(format!(
            "{subscriptions} subscription(s) not imported; use a ws step with subprotocol graphql-transport-ws"
        ));
    }
    Ok(GraphQlImportResult {
        yaml: render_http_spec(&target, &hosts, &notes, &scenarios),
        required_env_vars: env_vars.into_iter().collect(),
    })
}

/// Scaffold a spec from a `.graphql`/`.sdl` file, or a saved introspection `.json` result.
pub fn import_graphql_file(
    path: &std::path::Path,
    extra_headers: &[(String, String)],
) -> Result<GraphQlImportResult, GraphQlImportError> {
    let io_err = |reason: String| GraphQlImportError::Io {
        path: path.display().to_string(),
        reason,
    };
    let size = std::fs::metadata(path)
        .map_err(|e| io_err(e.to_string()))?
        .len();
    if size > MAX_SCHEMA_BYTES as u64 {
        return Err(io_err(format!("file exceeds {MAX_SCHEMA_BYTES} bytes")));
    }
    let text = std::fs::read_to_string(path).map_err(|e| io_err(e.to_string()))?;
    let is_json = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    let schema = if is_json {
        let doc = serde_json::from_str(&text)
            .map_err(|e| GraphQlImportError::InvalidSchema(e.to_string()))?;
        GraphQlSchema::from_introspection(&doc)
    } else {
        GraphQlSchema::from_sdl(&text)
    }
    .map_err(GraphQlImportError::InvalidSchema)?;
    import_graphql_schema(&schema, None, extra_headers)
}

/// Introspect a live endpoint through the SSRF-pinned connector and scaffold a spec.
///
/// Redirects are not followed, the response is size-capped, and the whole exchange is bounded by
/// the connector's `request` timeout.
#[cfg(feature = "protocols")]
pub async fn import_graphql_introspection(
    connector: &loadbench_core::protocols::ProtocolConnector,
    endpoint: &str,
    headers: &[(String, String)],
) -> Result<GraphQlImportResult, GraphQlImportError> {
    let fail = |e: String| GraphQlImportError::Introspection(e);
    let shown = strip_userinfo(endpoint);
    let uri: http::Uri = endpoint
        .parse()
        .map_err(|_| GraphQlImportError::InvalidUrl(shown.clone(), "not a valid URI"))?;
    // Credentials in the authority would be sent in `Host` and echoed in errors.
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err(GraphQlImportError::InvalidUrl(
            shown,
            "credentials in the URL are not supported; pass them with --header",
        ));
    }
    let mut map = http::HeaderMap::new();
    for (name, value) in headers {
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| fail(format!("invalid header name '{name}'")))?;
        let value = http::HeaderValue::from_str(value)
            .map_err(|_| fail(format!("invalid value for header '{name}'")))?;
        map.insert(name, value);
    }
    let body = serde_json::json!({
        "query": INTROSPECTION_QUERY,
        "operationName": "IntrospectionQuery"
    });
    let (status, bytes) = connector
        .post_json(&uri, map, &body, MAX_SCHEMA_BYTES)
        .await
        .map_err(|e| fail(e.to_string()))?;
    if !status.is_success() {
        return Err(fail(format!("endpoint returned HTTP {status}")));
    }
    let doc: Value = serde_json::from_slice(&bytes)
        .map_err(|_| fail("response is not valid JSON".to_string()))?;
    let schema = GraphQlSchema::from_introspection(&doc).map_err(fail)?;
    import_graphql_schema(&schema, Some(endpoint), headers)
}

/// Generate a schema-valid `loadbench.yaml` document for a single GraphQL endpoint and operation.
pub fn import_graphql(
    endpoint_url: &str,
    query: &str,
    variables_json: Option<&str>,
    operation_name: Option<&str>,
    extra_headers: &[(String, String)],
) -> Result<GraphQlImportResult, GraphQlImportError> {
    let parsed = parse_url(endpoint_url)?;
    let payload = build_graphql_payload(query, variables_json, operation_name)?;

    let mut env_vars = BTreeSet::new();
    let path_and_query =
        build_path_and_query(&parsed.path, parsed.query.as_deref(), None, &mut env_vars);

    let mut headers = Vec::new();
    upsert_header(
        &mut headers,
        "Content-Type".to_string(),
        "application/json".to_string(),
    );
    for (k, v) in extra_headers {
        let mut val = v.clone();
        rewrite_sensitive_header(k, &mut val, &mut env_vars);
        upsert_header(&mut headers, k.clone(), val);
    }

    let step_name = infer_operation_name(query).unwrap_or_else(|| "graphql_request".to_string());

    let mut out = String::new();
    let _ = writeln!(out, "version: \"1\"");
    let _ = writeln!(out, "kind: \"http\"");
    let _ = writeln!(
        out,
        "target: {}",
        yaml_quote(&strip_userinfo(&parsed.target))
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "safety:");
    let _ = writeln!(out, "  allow_hosts: [{}]", yaml_quote(&parsed.host));
    let _ = writeln!(out);
    let _ = writeln!(out, "phases:");
    let _ = writeln!(out, "  - name: \"default\"");
    let _ = writeln!(out, "    executor: \"constant-arrival-rate\"");
    let _ = writeln!(out, "    rate: 10");
    let _ = writeln!(out, "    duration: \"30s\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "scenarios:");
    let _ = writeln!(out, "  - name: \"imported_graphql\"");
    let _ = writeln!(out, "    steps:");
    let _ = writeln!(out, "      - name: {}", yaml_quote(&step_name));
    let _ = writeln!(
        out,
        "        {}: {}",
        HttpMethod::Post.yaml_key(),
        yaml_quote(&path_and_query)
    );
    let _ = writeln!(out, "        headers:");
    for (k, v) in &headers {
        let _ = writeln!(out, "          {}: {}", yaml_quote(k), yaml_quote(v));
    }
    let _ = writeln!(out, "        json:");
    write_yaml_value(&mut out, &payload, 10);

    Ok(GraphQlImportResult {
        yaml: out,
        required_env_vars: env_vars.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use loadbench_core::config::{self, EnvOptions, ProcessEnv};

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
            ("Authorization".to_string(), "Bearer sekret-1".to_string()),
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
            assert!(
                res.yaml.contains("&page=2") && res.required_env_vars.contains(&var.to_string())
            );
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

    #[test]
    fn import_graphql_generates_valid_loadbench_yaml() {
        let res = import_graphql(
            "https://api.example.com/graphql",
            "query ListOrders($limit: Int) { orders(limit: $limit) { id } }",
            Some(r#"{"limit": 25}"#),
            None,
            &[("Authorization".to_string(), "Bearer gql_secret".to_string())],
        )
        .expect("import_graphql should succeed");

        assert!(res.yaml.contains("post: \"/graphql\""));
        assert!(res.yaml.contains("Bearer ${AUTH_TOKEN}"));
        assert!(!res.yaml.contains("gql_secret"));
        assert!(res.yaml.contains("\"operationName\": \"ListOrders\""));
        assert!(res.yaml.contains("\"limit\": 25"));
        assert_eq!(res.required_env_vars, vec!["AUTH_TOKEN".to_string()]);

        config::validate_str_with_env(
            &res.yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("generated GraphQL YAML must pass validation");
    }

    #[test]
    fn import_graphql_strips_userinfo_from_target_and_preserves_at_in_path_query() {
        let res = import_graphql(
            "https://gqluser:gql_pw@api.example.com:8443/users/@me?email=a@b.com",
            "query Ping { ping }",
            None,
            None,
            &[],
        )
        .expect("import_graphql with userinfo should succeed");
        assert!(
            res.yaml
                .contains("target: \"https://api.example.com:8443\"")
        );
        assert!(res.yaml.contains("allow_hosts: [\"api.example.com\"]"));
        assert!(res.yaml.contains("post: \"/users/@me?email=a@b.com\""));
        assert!(!res.yaml.contains("gqluser"));
        assert!(!res.yaml.contains("gql_pw"));
        config::validate_str(&res.yaml).expect("generated GraphQL YAML must pass validation");

        let res_no_port = import_graphql(
            "https://gqluser:gql_pw@api.example.com/graphql",
            "query Ping { ping }",
            None,
            None,
            &[],
        )
        .expect("import_graphql without port should succeed");
        assert!(
            res_no_port
                .yaml
                .contains("target: \"https://api.example.com\"")
        );
        assert!(!res_no_port.yaml.contains("gql_pw"));

        assert_eq!(
            strip_userinfo("https://api.example.com/users/@me?email=a@b.com#frag"),
            "https://api.example.com/users/@me?email=a@b.com#frag"
        );
        assert_eq!(
            strip_userinfo("https://u:p@api.example.com/users/@me?email=a@b.com"),
            "https://api.example.com/users/@me?email=a@b.com"
        );
    }
}
