//! Insomnia v4 export importer (JSON or YAML).

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use super::collection::{
    Auth, Body, CollectionImportError, CollectionImportResult, Request, build_spec, read_capped,
};
use super::openapi::parse_openapi_value;

/// Import an Insomnia v4 export file.
pub fn import_insomnia_file(path: &Path) -> Result<CollectionImportResult, CollectionImportError> {
    import_insomnia_str(&read_capped(path)?)
}

/// Import an Insomnia v4 export document.
pub fn import_insomnia_str(input: &str) -> Result<CollectionImportResult, CollectionImportError> {
    let doc =
        parse_openapi_value(input).map_err(|e| CollectionImportError::Invalid(e.to_string()))?;
    let format = doc.get("__export_format").and_then(Value::as_u64);
    if format != Some(4) {
        return Err(CollectionImportError::Invalid(
            "expected an Insomnia v4 export ('__export_format: 4')".to_string(),
        ));
    }
    let resources = doc
        .get("resources")
        .and_then(Value::as_array)
        .ok_or_else(|| CollectionImportError::Invalid("missing 'resources' array".to_string()))?;

    let text = |v: &Value, key: &str| {
        v.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let parents: HashMap<String, String> = resources
        .iter()
        .map(|r| (text(r, "_id"), text(r, "parentId")))
        .collect();
    let groups: HashMap<String, String> = resources
        .iter()
        .filter(|r| text(r, "_type") == "request_group")
        .map(|r| (text(r, "_id"), text(r, "name")))
        .collect();

    let mut notes = Vec::new();
    let mut requests = Vec::new();
    for resource in resources {
        match text(resource, "_type").as_str() {
            "request" => {}
            kind @ ("grpc_request" | "websocket_request") => {
                notes.push(format!("skipped '{}': {kind}", text(resource, "name")));
                continue;
            }
            _ => continue,
        }
        let mut name = capped(&text(resource, "name"));
        // Prefix with folder names; the bound also terminates on parent cycles.
        let mut parent = text(resource, "parentId");
        for _ in 0..16 {
            if let Some(group) = groups.get(&parent) {
                name = capped(&format!("{} / {name}", capped(group)));
            }
            match parents.get(&parent) {
                Some(next) => parent.clone_from(next),
                None => break,
            }
        }
        let body = insomnia_body(resource.get("body"), &name, &mut notes);
        let auth = insomnia_auth(resource.get("authentication"), &name, &mut notes);
        requests.push(Request {
            name,
            method: text(resource, "method"),
            url: text(resource, "url"),
            query: pairs(resource.get("parameters")),
            headers: pairs(resource.get("headers")),
            auth,
            body,
        });
    }
    build_spec("imported_insomnia", requests, notes)
}

/// Enabled `{name, value}` entries.
fn pairs(value: Option<&Value>) -> Vec<(String, String)> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|p| p.get("disabled").and_then(Value::as_bool) != Some(true))
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?.trim();
            let value = p.get("value").and_then(Value::as_str).unwrap_or_default();
            (!name.is_empty()).then(|| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// Longest request or folder name kept, so hostile exports cannot multiply memory.
const MAX_NAME_CHARS: usize = 200;

fn capped(name: &str) -> String {
    name.chars().take(MAX_NAME_CHARS).collect()
}

fn insomnia_auth(auth: Option<&Value>, name: &str, notes: &mut Vec<String>) -> Option<Auth> {
    let auth = auth?;
    if auth.get("disabled").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    match auth.get("type").and_then(Value::as_str)? {
        "bearer" | "oauth2" => Some(Auth::Bearer),
        "basic" => Some(Auth::Basic),
        "apikey" => {
            let key = auth.get("key").and_then(Value::as_str)?.to_string();
            match auth.get("addTo").and_then(Value::as_str) {
                Some("queryParams") => Some(Auth::ApiKeyQuery(key)),
                _ => Some(Auth::ApiKeyHeader(key)),
            }
        }
        "none" | "" => None,
        other => {
            notes.push(format!("'{name}': '{other}' authentication not imported"));
            None
        }
    }
}

fn insomnia_body(body: Option<&Value>, name: &str, notes: &mut Vec<String>) -> Body {
    let Some(body) = body else { return Body::None };
    let mime_raw = body.get("mimeType").and_then(Value::as_str);
    let mime_base = mime_raw.map(|m| m.split(';').next().unwrap_or(m).trim().to_ascii_lowercase());
    let text = body.get("text").and_then(Value::as_str).unwrap_or_default();
    match mime_base.as_deref() {
        Some("application/json") => Body::Json(text.to_string()),
        Some("application/x-www-form-urlencoded") => Body::Form(pairs(body.get("params"))),
        Some("application/graphql") => {
            let doc: Value = serde_json::from_str(text).unwrap_or_default();
            Body::GraphQl {
                operation_name: doc
                    .get("operationName")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                query: doc
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                variables: doc.get("variables").map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                }),
            }
        }
        Some("multipart/form-data" | "application/octet-stream") => {
            notes.push(format!("'{name}': file/multipart body not imported"));
            Body::None
        }
        _ if text.is_empty() => Body::None,
        _ => Body::Text {
            content_type: mime_raw.map(ToOwned::to_owned),
            text: text.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loadbench_core::config::{self, EnvOptions, Spec};
    use serde_json::json;

    fn spec(yaml: &str, env: &[&str]) -> Spec {
        let env: HashMap<String, String> = env
            .iter()
            .map(|k| ((*k).to_string(), "https://env.example.com".to_string()))
            .collect();
        config::validate_str_with_env(yaml, &env, EnvOptions::default())
            .expect("valid generated YAML")
            .spec
            .unwrap()
    }

    fn export() -> Value {
        json!({ "_type": "export", "__export_format": 4, "resources": [
            { "_id": "wrk", "_type": "workspace", "parentId": null, "name": "W" },
            { "_id": "env", "_type": "environment", "parentId": "wrk",
              "data": { "base_url": "https://prod.internal", "innocuous": "env-secret-1" } },
            { "_id": "fld", "_type": "request_group", "parentId": "wrk", "name": "Users" },
            { "_id": "r1", "_type": "request", "parentId": "fld", "name": "Login", "method": "POST",
              "url": "{{ _.base_url }}/login",
              "headers": [
                { "name": "X-Vendor-Token", "value": "hdr-secret-2" },
                { "name": "X-Off", "value": "no", "disabled": true }
              ],
              "body": { "mimeType": "application/json", "text": "{\"user\":\"a\",\"password\":\"body-secret-3\",\"n\":1}" },
              "authentication": { "type": "bearer", "token": "bearer-secret-4" } },
            { "_id": "r2", "_type": "request", "parentId": "wrk", "name": "Login", "method": "get",
              "url": "{{ _.base_url }}/search?api_key=query-secret-5&q=a",
              "parameters": [ { "name": "page", "value": "{{ page }}" }, { "name": "session_token", "value": "query-secret-6" } ],
              "authentication": { "type": "apikey", "key": "X-API-Key", "value": "key-secret-7" } },
            { "_id": "r3", "_type": "request", "name": "Form", "method": "POST", "url": "{{ _.base_url }}/form",
              "body": { "mimeType": "application/x-www-form-urlencoded", "params": [
                { "name": "a b", "value": "1&2" }, { "name": "client_secret", "value": "form-secret-8" } ] } },
            { "_id": "r4", "_type": "request", "name": "Gql", "method": "POST", "url": "https://u:url-secret-9@gql.example.com/graphql",
              "body": { "mimeType": "application/graphql", "text": "{\"query\":\"query A { a } query B { b }\",\"variables\":{\"x\":1},\"operationName\":\"B\"}" } },
            { "_id": "r7", "_type": "request", "name": "Digest", "method": "GET", "url": "https://a.example.com/d",
              "authentication": { "type": "digest", "username": "u", "password": "digest-secret" } },
            { "_id": "r5", "_type": "request", "name": "Opt", "method": "OPTIONS", "url": "https://a.example.com" },
            { "_id": "r6", "_type": "grpc_request", "name": "Rpc" }
        ]})
    }

    #[test]
    fn export_becomes_a_valid_spec_without_secrets() {
        let res = import_insomnia_str(&export().to_string()).unwrap();
        for n in 1..=9 {
            assert!(!res.yaml.contains(&format!("secret-{n}")), "secret {n}");
        }
        assert!(!res.yaml.contains("prod.internal"));
        assert_eq!(
            res.required_env_vars,
            [
                "API_KEY",
                "AUTH_TOKEN",
                "BASE_URL",
                "CLIENT_SECRET",
                "PAGE",
                "PASSWORD",
                "SESSION_TOKEN",
                "X_VENDOR_TOKEN"
            ]
        );
        let env: Vec<&str> = res.required_env_vars.iter().map(String::as_str).collect();
        let spec = spec(&res.yaml, &env);
        assert_eq!(spec.target, "https://env.example.com");
        assert!(spec.safety.allow_hosts.is_empty());
        let steps = &spec.scenarios[0].steps;
        let names: Vec<&str> = steps.iter().map(|s| s.name.as_deref().unwrap()).collect();
        assert_eq!(names, ["Users / Login", "Login", "Form", "Gql", "Digest"]);
        assert_eq!(steps[0].post.as_deref(), Some("/login"));
        assert!(!steps[0].headers.contains_key("X-Off"));
        assert_eq!(steps[0].json.as_ref().unwrap()["n"], 1);
        assert!(
            steps[1]
                .get
                .as_deref()
                .unwrap()
                .starts_with("/search?api_key=")
        );
        assert!(
            steps[2]
                .body
                .as_deref()
                .unwrap()
                .starts_with("a+b=1%262&client_secret=")
        );
        assert_eq!(
            steps[3].post.as_deref(),
            Some("https://gql.example.com/graphql")
        );
        assert_eq!(steps[3].json.as_ref().unwrap()["variables"]["x"], 1);
        assert_eq!(steps[3].json.as_ref().unwrap()["operationName"], "B");
        assert!(!res.yaml.contains("digest-secret"));
        for note in [
            "skipped 'Opt'",
            "skipped 'Rpc'",
            "'Digest': 'digest' authentication not imported",
        ] {
            assert!(res.yaml.contains(note), "{note}");
        }
    }

    #[test]
    fn yaml_exports_and_static_hosts() {
        let res = import_insomnia_str(
            "_type: export\n__export_format: 4\nresources:\n  - _id: r\n    _type: request\n    name: Ping\n    method: GET\n    url: https://api.example.com/ping\n",
        )
        .unwrap();
        let spec = spec(&res.yaml, &[]);
        assert_eq!(spec.safety.allow_hosts, ["api.example.com"]);
        assert!(res.required_env_vars.is_empty());
    }

    #[test]
    fn invalid_exports_are_rejected() {
        for bad in [
            "",
            "[]",
            "{\"__export_format\": 5, \"resources\": []}",
            "{\"__export_format\": 4}",
            "{\"__export_format\": 4, \"resources\": []}",
        ] {
            assert!(import_insomnia_str(bad).is_err(), "{bad}");
        }
        // Folder cycles terminate.
        let cyclic = json!({ "__export_format": 4, "resources": [
            { "_id": "a", "_type": "request_group", "parentId": "b", "name": "A" },
            { "_id": "b", "_type": "request_group", "parentId": "a", "name": "B" },
            { "_id": "r", "_type": "request", "parentId": "a", "name": "R", "method": "GET", "url": "https://a.example.com" }
        ]});
        assert!(import_insomnia_str(&cyclic.to_string()).is_ok());

        // Huge self-parented folder names stay bounded.
        let huge = json!({ "__export_format": 4, "resources": [
            { "_id": "g", "_type": "request_group", "parentId": "g", "name": "x".repeat(100_000) },
            { "_id": "r", "_type": "request", "parentId": "g", "name": "R", "method": "GET", "url": "https://a.example.com" }
        ]});
        let res = import_insomnia_str(&huge.to_string()).unwrap();
        assert!(res.yaml.len() < 10_000);
    }

    #[test]
    fn mime_parameters_are_stripped_before_json_and_graphql_matching() {
        let doc = json!({ "__export_format": 4, "resources": [
            { "_id": "r1", "_type": "request", "name": "JsonWithCharset", "method": "POST",
              "url": "https://api.example.com/login",
              "body": { "mimeType": "application/json; charset=utf-8",
                        "text": "{\"user\":\"alice\",\"password\":\"raw-secret-1\"}" } },
            { "_id": "r2", "_type": "request", "name": "GqlWithCharset", "method": "POST",
              "url": "https://api.example.com/graphql",
              "body": { "mimeType": "application/graphql; charset=UTF-8",
                        "text": "{\"query\":\"query Q { ok }\",\"operationName\":\"{{op_name}}\",\"variables\":\"{\\\"id\\\": {{uid}}}\"}" } }
        ]});
        let res = import_insomnia_str(&doc.to_string()).unwrap();
        assert!(!res.yaml.contains("raw-secret-1"), "{}", res.yaml);
        assert!(res.yaml.contains("${PASSWORD}"), "{}", res.yaml);
        assert!(res.yaml.contains("${OP_NAME}"), "{}", res.yaml);
        assert!(res.yaml.contains("${UID}"), "{}", res.yaml);
    }
}
