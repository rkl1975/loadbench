//! Postman authentication inheritance/rewriting and request body extraction.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::common::sanitize_env_name;
use crate::curl::{header_is_json, upsert_header};
use crate::graphql::build_graphql_payload;

use super::PostmanImportError;
use super::schema::{PostmanAuth, PostmanBody, PostmanKeyValue};
use super::url_vars::{
    encode_form_component_preserving_env, substitute_postman_vars, value_to_string,
};

pub(super) fn merge_auth<'a>(
    parent: Option<&'a PostmanAuth>,
    child: Option<&'a PostmanAuth>,
) -> Option<&'a PostmanAuth> {
    match child {
        Some(c) if c.auth_type.eq_ignore_ascii_case("noauth") => None,
        Some(c) => Some(c),
        None => parent.filter(|p| !p.auth_type.eq_ignore_ascii_case("noauth")),
    }
}

pub(super) fn apply_postman_auth(
    auth: &PostmanAuth,
    headers: &mut Vec<(String, String)>,
    extra_query_parts: &mut Vec<String>,
    env_vars: &mut BTreeSet<String>,
) {
    match auth.auth_type.to_ascii_lowercase().as_str() {
        "bearer" => {
            env_vars.insert("AUTH_TOKEN".to_string());
            upsert_header(
                headers,
                "Authorization".to_string(),
                "Bearer ${AUTH_TOKEN}".to_string(),
            );
        }
        "basic" => {
            env_vars.insert("BASIC_AUTH".to_string());
            upsert_header(
                headers,
                "Authorization".to_string(),
                "Basic ${BASIC_AUTH}".to_string(),
            );
        }
        "apikey" => {
            let key_name = auth_kv_string(&auth.apikey, "key")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "X-API-Key".to_string());
            let location = auth_kv_string(&auth.apikey, "in").unwrap_or_else(|| "header".into());
            let env_name = if key_name.eq_ignore_ascii_case("x-api-key")
                || key_name.eq_ignore_ascii_case("api_key")
                || key_name.eq_ignore_ascii_case("apikey")
            {
                "API_KEY".to_string()
            } else {
                sanitize_env_name(&key_name, "SECRET")
            };
            env_vars.insert(env_name.clone());

            if location.eq_ignore_ascii_case("query") {
                extra_query_parts.push(format!("{key_name}=${{{env_name}}}"));
            } else {
                upsert_header(headers, key_name, format!("${{{env_name}}}"));
            }
        }
        _ => {}
    }
}

fn auth_kv_string(items: &[PostmanKeyValue], target_key: &str) -> Option<String> {
    items
        .iter()
        .find(|kv| kv.disabled != Some(true) && kv.key.eq_ignore_ascii_case(target_key))
        .and_then(|kv| kv.value.as_ref())
        .and_then(value_to_string)
}

pub(super) fn extract_body(
    body: Option<&PostmanBody>,
    headers: &mut Vec<(String, String)>,
    step_name: &str,
    variables: &BTreeMap<String, String>,
    env_vars: &mut BTreeSet<String>,
) -> Result<(Option<Value>, Option<String>), PostmanImportError> {
    let Some(b) = body else {
        return Ok((None, None));
    };

    let mode = b
        .mode
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();

    match mode.as_str() {
        "graphql" => {
            let Some(gql) = b.graphql.as_ref() else {
                return Ok((None, None));
            };
            let query = gql.query.as_deref().unwrap_or("");
            let vars = gql
                .variables
                .as_deref()
                .map(|v| substitute_postman_vars(v, variables, env_vars));
            let payload = build_graphql_payload(query, vars.as_deref(), None).map_err(|err| {
                PostmanImportError::InvalidGraphQl {
                    item: step_name.to_string(),
                    source: err,
                }
            })?;
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            {
                upsert_header(
                    headers,
                    "Content-Type".to_string(),
                    "application/json".to_string(),
                );
            }
            Ok((Some(payload), None))
        }
        "urlencoded" => {
            let pairs: Vec<(String, String)> = b
                .urlencoded
                .iter()
                .filter(|kv| kv.disabled != Some(true) && !kv.key.is_empty())
                .map(|kv| {
                    let key = substitute_postman_vars(&kv.key, variables, env_vars);
                    let val = kv
                        .value
                        .as_ref()
                        .and_then(value_to_string)
                        .unwrap_or_default();
                    let resolved = substitute_postman_vars(&val, variables, env_vars);
                    (key, resolved)
                })
                .collect();
            if pairs.is_empty() {
                return Ok((None, None));
            }
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            {
                upsert_header(
                    headers,
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                );
            }
            let encoded: String = pairs
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        encode_form_component_preserving_env(k, env_vars),
                        encode_form_component_preserving_env(v, env_vars)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");
            Ok((None, Some(encoded)))
        }
        _ => {
            let Some(raw) = b.raw.as_deref() else {
                return Ok((None, None));
            };
            if raw.trim().is_empty() {
                return Ok((None, None));
            }
            let substituted = substitute_postman_vars(raw, variables, env_vars);
            let raw_is_json = b
                .options
                .as_ref()
                .and_then(|o| o.raw.as_ref())
                .and_then(|r| r.language.as_deref())
                .is_some_and(|l| l.eq_ignore_ascii_case("json"))
                || header_is_json(headers);

            if (raw_is_json || substituted.trim_start().starts_with('{'))
                && let Some(val) = serde_json::from_str::<Value>(&substituted)
                    .ok()
                    .filter(|v| matches!(v, Value::Object(_) | Value::Array(_)))
            {
                return Ok((Some(val), None));
            }
            Ok((None, Some(substituted)))
        }
    }
}
