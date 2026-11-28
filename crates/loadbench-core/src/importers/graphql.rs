//! GraphQL query/mutation + variables JSON payload builder and `loadbench.yaml` importer helper.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::{Map, Value};
use thiserror::Error;

use super::curl::{
    CurlImportError, HttpMethod, build_path_and_query, parse_url, rewrite_sensitive_header,
    upsert_header, write_yaml_value, yaml_quote,
};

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
    let _ = writeln!(out, "target: {}", yaml_quote(&parsed.target));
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
    use crate::config::{self, EnvOptions, ProcessEnv};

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
}
