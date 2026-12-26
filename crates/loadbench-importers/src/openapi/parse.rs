//! OpenAPI 3.0/3.1 document loading, server target resolution, and operation import driver.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use loadbench_core::util::yaml::{YamlJsonError, YamlJsonOptions, parse_yaml_str_to_json};
use serde_json::{Map, Value};

use crate::common::{
    ImportedBody, ImportedScenario, ImportedStep, deduplicate_name, render_http_spec,
    sanitize_identifier,
};
use crate::curl::{HttpMethod, build_path_and_query, parse_url};

use super::params_body::{
    collect_parameters, extract_request_body, join_base_and_path, resolve_path_template,
};
use super::security::{apply_security, extract_security_schemes, parse_security_requirements};
use super::{OpenApiImportError, OpenApiImportResult};

const SUPPORTED_METHODS: [(&str, HttpMethod); 5] = [
    ("get", HttpMethod::Get),
    ("post", HttpMethod::Post),
    ("put", HttpMethod::Put),
    ("patch", HttpMethod::Patch),
    ("delete", HttpMethod::Delete),
];

/// Convert an OpenAPI 3.0 or 3.1 YAML/JSON string into a schema-valid `loadbench.yaml`
/// document, extracting `components.securitySchemes` into `${ENV_VAR}` placeholders.
pub fn import_openapi_str(input: &str) -> Result<OpenApiImportResult, OpenApiImportError> {
    let root = parse_openapi_value(input)?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| OpenApiImportError::InvalidSpec("root must be an object".to_string()))?;

    let version = root_obj
        .get("openapi")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            OpenApiImportError::InvalidSpec("missing required 'openapi' version field".to_string())
        })?;
    if !version.starts_with("3.") {
        return Err(OpenApiImportError::UnsupportedVersion(version.to_string()));
    }

    let (target, host, base_path) = extract_server_target(root_obj)?;
    let security_schemes = extract_security_schemes(&root);
    let global_security = parse_security_requirements(root_obj.get("security"));

    let mut env_vars = BTreeSet::new();
    let mut used_names = HashSet::new();
    let mut steps = Vec::new();

    let paths = root_obj
        .get("paths")
        .and_then(Value::as_object)
        .ok_or(OpenApiImportError::NoOperations)?;

    for (raw_path, path_item) in paths {
        let Some(path_obj) = path_item.as_object() else {
            continue;
        };
        let path_params = path_obj.get("parameters").and_then(Value::as_array);

        for (method_key, http_method) in SUPPORTED_METHODS {
            let Some(op_val) = path_obj.get(method_key) else {
                continue;
            };
            let Some(op_obj) = op_val.as_object() else {
                continue;
            };

            let step_num = steps.len() + 1;
            let base_name = op_obj
                .get("operationId")
                .and_then(Value::as_str)
                .map(sanitize_identifier)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("step_{step_num}"));
            let step_name = deduplicate_name(&base_name, &mut used_names);

            let mut headers: Vec<(String, String)> = Vec::new();
            let mut query_pairs: Vec<String> = Vec::new();
            let mut path_param_values: BTreeMap<String, String> = BTreeMap::new();

            // Apply security schemes (operation-level overrides root-level; `security: []` opts out).
            let op_security = parse_security_requirements(op_obj.get("security"));
            let effective_security = match (&op_security, &global_security) {
                (Some(op_sec), _) => Some(op_sec.as_slice()),
                (None, Some(glob_sec)) => Some(glob_sec.as_slice()),
                (None, None) => None,
            };
            let op_label = format!(
                "{step_name} ({} {raw_path})",
                method_key.to_ascii_uppercase()
            );
            apply_security(
                &op_label,
                effective_security,
                &security_schemes,
                &mut headers,
                &mut query_pairs,
                &mut env_vars,
            )?;

            // Apply path-level and operation-level parameters (path, query & header).
            collect_parameters(
                &root,
                path_params,
                op_obj.get("parameters").and_then(Value::as_array),
                &mut headers,
                &mut query_pairs,
                &mut path_param_values,
                &mut env_vars,
            );

            let raw_full_path = join_base_and_path(&base_path, raw_path);
            let full_path = resolve_path_template(&raw_full_path, &path_param_values);
            let extra_query = if query_pairs.is_empty() {
                None
            } else {
                Some(query_pairs.join("&"))
            };
            let path_and_query =
                build_path_and_query(&full_path, None, extra_query.as_deref(), &mut env_vars);

            let (json_body, raw_body) =
                extract_request_body(&root, op_obj.get("requestBody"), &mut headers);

            steps.push(ImportedStep {
                name: step_name,
                method: http_method,
                path: path_and_query,
                headers,
                body: json_body
                    .map(ImportedBody::Json)
                    .or_else(|| raw_body.map(ImportedBody::Raw)),
                checks: Vec::new(),
            });
        }
    }

    if steps.is_empty() {
        return Err(OpenApiImportError::NoOperations);
    }

    let scenario_name = root_obj
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(Value::as_str)
        .map(sanitize_identifier)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "imported_openapi".to_string());

    let imported_steps = steps.len();
    let scenarios = [ImportedScenario {
        name: scenario_name,
        weight: None,
        steps,
    }];
    let allow_hosts = BTreeSet::from([host]);
    let yaml = render_http_spec(&target, &allow_hosts, &[], &scenarios);
    Ok(OpenApiImportResult {
        yaml,
        required_env_vars: env_vars.into_iter().collect(),
        imported_steps,
    })
}

/// Load an OpenAPI 3.0/3.1 YAML or JSON file from disk and convert it into a
/// schema-valid `loadbench.yaml` document.
pub fn import_openapi_file(path: &Path) -> Result<OpenApiImportResult, OpenApiImportError> {
    let contents =
        crate::common::read_bounded_utf8_file(path, loadbench_core::config::MAX_YAML_BYTES as u64)
            .map_err(|e| e.into_io(path))?;
    import_openapi_str(&contents)
}

pub(crate) fn parse_openapi_value(input: &str) -> Result<Value, OpenApiImportError> {
    let trimmed = input.trim_start();
    if input.len() > loadbench_core::config::MAX_YAML_BYTES {
        if trimmed.starts_with('{') {
            return Err(OpenApiImportError::InvalidSpec(format!(
                "JSON input exceeds maximum size of {} bytes",
                loadbench_core::config::MAX_YAML_BYTES
            )));
        }
        return Err(OpenApiImportError::Yaml(format!(
            "YAML input exceeds maximum size of {} bytes",
            loadbench_core::config::MAX_YAML_BYTES
        )));
    }
    if trimmed.starts_with('{') {
        return Ok(serde_json::from_str(input)?);
    }

    let opts = YamlJsonOptions {
        reject_duplicate_keys: true,
        allow_non_string_keys: true,
        allow_representation: true,
        max_depth: 64,
        max_nodes: Some(65_536),
    };
    parse_yaml_str_to_json(input, &opts).map_err(|err| match err {
        YamlJsonError::DocumentCount(n) => {
            OpenApiImportError::Yaml(format!("expected exactly 1 YAML document, found {n}"))
        }
        other => OpenApiImportError::Yaml(other.to_string()),
    })
}

fn extract_server_target(
    root_obj: &Map<String, Value>,
) -> Result<(String, String, String), OpenApiImportError> {
    let Some(servers) = root_obj.get("servers").and_then(Value::as_array) else {
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            String::new(),
        ));
    };

    let Some(first) = servers.first().and_then(Value::as_object) else {
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            String::new(),
        ));
    };

    let Some(raw_url) = first.get("url").and_then(Value::as_str).map(str::trim) else {
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            String::new(),
        ));
    };

    if raw_url.is_empty() {
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            String::new(),
        ));
    }

    // Substitute OpenAPI server variables with their defaults if present.
    let mut resolved_url = raw_url.to_string();
    if let Some(vars) = first.get("variables").and_then(Value::as_object) {
        for (var_name, var_def) in vars {
            if let Some(default_val) = var_def.get("default").and_then(Value::as_str) {
                resolved_url = resolved_url.replace(&format!("{{{var_name}}}"), default_val);
            }
        }
    }

    if resolved_url.starts_with('/') {
        let base_path = resolved_url.trim_end_matches('/').to_string();
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            base_path,
        ));
    }

    let parsed = parse_url(&resolved_url)?;
    let base_path = if parsed.path == "/" {
        String::new()
    } else {
        parsed.path.trim_end_matches('/').to_string()
    };
    Ok((parsed.target, parsed.host, base_path))
}
