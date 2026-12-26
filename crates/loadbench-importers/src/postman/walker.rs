//! Postman collection tree traversal and step conversion driver.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use crate::common::{
    ImportedBody, ImportedScenario, ImportedStep, deduplicate_name, render_http_spec,
    sanitize_identifier,
};
use crate::curl::{
    HttpMethod, build_path_and_query, parse_url, rewrite_sensitive_header, upsert_header,
};

use super::auth_body::{apply_postman_auth, extract_body, merge_auth};
use super::schema::{PostmanAuth, PostmanCollection, PostmanItem, PostmanRequest, PostmanVariable};
use super::url_vars::{resolve_url_string, substitute_postman_vars, value_to_string};
use super::{PostmanImportError, PostmanImportResult};

struct ImportContext<'a> {
    variables: &'a BTreeMap<String, String>,
    env_vars: &'a mut BTreeSet<String>,
    allow_hosts: &'a mut BTreeSet<String>,
    primary_target: &'a mut Option<String>,
    used_names: &'a mut HashSet<String>,
    steps: &'a mut Vec<ImportedStep>,
}

/// Convert a Postman v2.1 collection JSON string into a schema-valid `loadbench.yaml` document,
/// rewriting `bearer`, `basic`, and `apikey` auth schemes as well as sensitive headers and query
/// parameters into `${ENV_VAR}` placeholders.
pub fn import_postman_str(input: &str) -> Result<PostmanImportResult, PostmanImportError> {
    let collection: PostmanCollection = serde_json::from_str(input)?;
    let variables = collect_variables(&collection.variable);

    let mut env_vars = BTreeSet::new();
    let mut allow_hosts = BTreeSet::new();
    let mut primary_target = None;
    let mut used_names = HashSet::new();
    let mut steps = Vec::new();

    let mut ctx = ImportContext {
        variables: &variables,
        env_vars: &mut env_vars,
        allow_hosts: &mut allow_hosts,
        primary_target: &mut primary_target,
        used_names: &mut used_names,
        steps: &mut steps,
    };

    visit_items(&collection.item, &[], collection.auth.as_ref(), &mut ctx)?;

    let Some(target) = primary_target else {
        return Err(PostmanImportError::EmptyCollection);
    };

    let scenario_name = collection
        .info
        .and_then(|i| i.name)
        .map(|n| sanitize_identifier(&n))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "imported_postman".to_string());

    let imported_steps = steps.len();
    let scenarios = [ImportedScenario {
        name: scenario_name,
        weight: None,
        steps,
    }];
    let yaml = render_http_spec(&target, &allow_hosts, &[], &scenarios);
    Ok(PostmanImportResult {
        yaml,
        required_env_vars: env_vars.into_iter().collect(),
        imported_steps,
    })
}

/// Load a Postman v2.1 collection JSON file from disk and convert it into `loadbench.yaml`.
pub fn import_postman_file(path: &Path) -> Result<PostmanImportResult, PostmanImportError> {
    let contents =
        crate::common::read_bounded_utf8_file(path, crate::common::MAX_IMPORTER_FILE_BYTES)
            .map_err(|e| e.into_io(path))?;
    import_postman_str(&contents)
}

fn collect_variables(vars: &[PostmanVariable]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for v in vars {
        if v.disabled == Some(true) || v.key.trim().is_empty() {
            continue;
        }
        if let Some(val) = v.value.as_ref().and_then(value_to_string)
            && !val.is_empty()
        {
            map.insert(v.key.trim().to_string(), val);
        }
    }
    map
}

fn visit_items(
    items: &[PostmanItem],
    folder_path: &[String],
    inherited_auth: Option<&PostmanAuth>,
    ctx: &mut ImportContext<'_>,
) -> Result<(), PostmanImportError> {
    for item in items {
        let item_name = item
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let effective_folder_auth = merge_auth(inherited_auth, item.auth.as_ref());

        if !item.item.is_empty() {
            let mut next_path = folder_path.to_vec();
            if let Some(name) = &item_name {
                next_path.push(name.clone());
            }
            visit_items(&item.item, &next_path, effective_folder_auth, ctx)?;
        }

        if let Some(req) = &item.request {
            import_request(
                req,
                item_name.as_deref(),
                folder_path,
                effective_folder_auth,
                ctx,
            )?;
        }
    }
    Ok(())
}

fn import_request(
    req: &PostmanRequest,
    item_name: Option<&str>,
    folder_path: &[String],
    inherited_auth: Option<&PostmanAuth>,
    ctx: &mut ImportContext<'_>,
) -> Result<(), PostmanImportError> {
    if req.method.trim().eq_ignore_ascii_case("OPTIONS") {
        return Ok(());
    }

    let method = HttpMethod::parse(&req.method)?;
    let mut url_env_vars = BTreeSet::new();
    let substituted_url = resolve_url_string(req.url.as_ref(), ctx.variables, &mut url_env_vars)?;
    let parsed = parse_url(&substituted_url)?;

    ctx.allow_hosts.insert(parsed.host.clone());
    let base_target = ctx
        .primary_target
        .get_or_insert_with(|| parsed.target.clone());

    let mut headers = Vec::new();
    for h in &req.header {
        if h.disabled == Some(true) || is_ignored_header(&h.key) {
            continue;
        }
        let mut val = substitute_postman_vars(&h.value, ctx.variables, ctx.env_vars);
        rewrite_sensitive_header(&h.key, &mut val, ctx.env_vars);
        upsert_header(&mut headers, h.key.clone(), val);
    }

    let mut extra_query_parts: Vec<String> = Vec::new();
    let effective_auth = merge_auth(inherited_auth, req.auth.as_ref());
    if let Some(auth) = effective_auth {
        apply_postman_auth(auth, &mut headers, &mut extra_query_parts, ctx.env_vars);
    }

    let extra_query = if extra_query_parts.is_empty() {
        None
    } else {
        Some(extra_query_parts.join("&"))
    };
    let path_and_query = build_path_and_query(
        &parsed.path,
        parsed.query.as_deref(),
        extra_query.as_deref(),
        ctx.env_vars,
    );
    // Only keep URL-derived env vars that survive `build_path_and_query` / fragment stripping
    // (e.g., sensitive query params in raw URLs are rewritten to canonical `${TOKEN}` / `${API_KEY}`).
    for var in url_env_vars {
        let placeholder = format!("${{{var}}}");
        if parsed.target.contains(&placeholder) || path_and_query.contains(&placeholder) {
            ctx.env_vars.insert(var);
        }
    }
    let target_or_path = if &parsed.target == base_target {
        path_and_query
    } else {
        format!("{}{}", parsed.target, path_and_query)
    };

    let step_label = build_step_label(folder_path, item_name, ctx.steps.len() + 1);
    let step_name = deduplicate_name(&step_label, ctx.used_names);

    let (json_body, raw_body) = extract_body(
        req.body.as_ref(),
        &mut headers,
        &step_name,
        ctx.variables,
        ctx.env_vars,
    )?;

    ctx.steps.push(ImportedStep {
        name: step_name,
        method,
        path: target_or_path,
        headers,
        body: json_body
            .map(ImportedBody::Json)
            .or_else(|| raw_body.map(ImportedBody::Raw)),
        checks: Vec::new(),
    });
    Ok(())
}

fn is_ignored_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(':')
        || matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "accept-encoding" | "transfer-encoding"
        )
}

fn build_step_label(folder_path: &[String], item_name: Option<&str>, index: usize) -> String {
    let mut parts: Vec<String> = folder_path
        .iter()
        .map(|p| sanitize_identifier(p))
        .filter(|p| !p.is_empty())
        .collect();
    if let Some(name) = item_name.map(sanitize_identifier).filter(|s| !s.is_empty()) {
        parts.push(name);
    }
    if parts.is_empty() {
        format!("step_{index}")
    } else {
        parts.join("_")
    }
}
