//! YAML rendering and secret rewriting shared by collection importers.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::Value;

use super::curl::{HttpMethod, rewrite_sensitive_header, write_yaml_value, yaml_quote};
use loadbench_core::safety::{is_sensitive_field_name, is_sensitive_header_name};

/// Body of an imported HTTP step.
#[derive(Debug, Clone)]
pub(crate) enum ImportedBody {
    Json(Value),
    Raw(String),
}

/// One HTTP step produced by an importer.
#[derive(Debug, Clone)]
pub(crate) struct ImportedStep {
    pub(crate) name: String,
    pub(crate) method: HttpMethod,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Option<ImportedBody>,
    /// Inline YAML check mappings, e.g. `status: 200`.
    pub(crate) checks: Vec<String>,
}

/// One scenario produced by an importer.
#[derive(Debug, Clone)]
pub(crate) struct ImportedScenario {
    pub(crate) name: String,
    pub(crate) weight: Option<u64>,
    pub(crate) steps: Vec<ImportedStep>,
}

/// Rewrite secret header values into `${ENV_VAR}` placeholders.
///
/// Extends [`rewrite_sensitive_header`] to every header the redactor treats as sensitive, so a
/// literal credential under an uncommon name is never written to disk.
pub(crate) fn rewrite_secret_header(
    name: &str,
    value: &mut String,
    env_vars: &mut BTreeSet<String>,
) {
    let original = value.clone();
    rewrite_sensitive_header(name, value, env_vars);
    if *value == original
        && !value.starts_with("${")
        && !value.trim().is_empty()
        && (is_sensitive_header_name(name) || is_sensitive_field_name(name))
    {
        let var = env_var_name(name);
        *value = format!("${{{var}}}");
        env_vars.insert(var);
    }
}

/// Drop `user:password@` from a `scheme://authority[/path?query#frag]` URL/target
/// so credentials are never written to disk or echoed in errors, while preserving `@` in path/query.
pub(crate) fn strip_userinfo(target: &str) -> String {
    match target.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, suffix) = match rest.find(['/', '?', '#']) {
                Some(pos) => (&rest[..pos], &rest[pos..]),
                None => (rest, ""),
            };
            let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            format!("{scheme}://{host}{suffix}")
        }
        None => target.to_string(),
    }
}

/// Rewrite the values of sensitive query parameters (by the redactor's field-name rules) into
/// `${ENV_VAR}` placeholders.
pub(crate) fn rewrite_query_secrets(query: &str, env_vars: &mut BTreeSet<String>) -> String {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value))
                if (is_sensitive_field_name(key) || is_sensitive_header_name(key))
                    && !value.is_empty()
                    && !value.starts_with("${") =>
            {
                let var = env_var_name(key);
                env_vars.insert(var.clone());
                format!("{key}=${{{var}}}")
            }
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Convert an arbitrary identifier into a valid `${ENV_VAR}` name.
pub(crate) fn env_var_name(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if !out.starts_with(|c: char| c.is_ascii_uppercase() || c == '_') {
        out.insert(0, '_');
    }
    out
}

/// Record every `${ENV_VAR}` placeholder found in `text`.
pub(crate) fn collect_env_vars(text: &str, env_vars: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        rest = &rest[start + 2..];
        if let Some(end) = rest.find('}') {
            let name = &rest[..end];
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                && !name.starts_with(|c: char| c.is_ascii_digit())
            {
                env_vars.insert(name.to_string());
            }
        }
    }
}

/// Replace string values under sensitive keys of a JSON body with `${ENV_VAR}` placeholders.
pub(crate) fn rewrite_secret_json(value: &mut Value, env_vars: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                match child {
                    Value::String(s)
                        if is_sensitive_field_name(key)
                            && !s.is_empty()
                            && !s.contains("${")
                            && !s.contains("{{") =>
                    {
                        let var = env_var_name(key);
                        *s = format!("${{{var}}}");
                        env_vars.insert(var);
                    }
                    other => rewrite_secret_json(other, env_vars),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_secret_json(item, env_vars);
            }
        }
        _ => {}
    }
}

/// Turn a display name into a step/scenario name that is unique within `used`.
pub(crate) fn unique_name(raw: &str, fallback: &str, used: &mut BTreeSet<String>) -> String {
    let trimmed = raw.trim();
    let base = if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    };
    let mut candidate = base.to_string();
    let mut n = 2usize;
    while !used.insert(candidate.clone()) {
        candidate = format!("{base} ({n})");
        n += 1;
    }
    candidate
}

/// Render a complete `kind: http` spec. `allow_hosts` is omitted when empty.
pub(crate) fn render_http_spec(
    target: &str,
    allow_hosts: &BTreeSet<String>,
    notes: &[String],
    scenarios: &[ImportedScenario],
) -> String {
    let mut out = String::new();
    for note in notes {
        let _ = writeln!(out, "# {}", note.replace(['\n', '\r'], " "));
    }
    let _ = writeln!(out, "version: \"1\"");
    let _ = writeln!(out, "kind: \"http\"");
    let _ = writeln!(out, "target: {}", yaml_quote(target));
    let _ = writeln!(out);
    if !allow_hosts.is_empty() {
        let hosts: Vec<String> = allow_hosts.iter().map(|h| yaml_quote(h)).collect();
        let _ = writeln!(out, "safety:");
        let _ = writeln!(out, "  allow_hosts: [{}]", hosts.join(", "));
        let _ = writeln!(out);
    }
    write_default_phases(&mut out);
    let _ = writeln!(out, "scenarios:");
    for scenario in scenarios {
        let _ = writeln!(out, "  - name: {}", yaml_quote(&scenario.name));
        if let Some(weight) = scenario.weight {
            let _ = writeln!(out, "    weight: {weight}");
        }
        let _ = writeln!(out, "    steps:");
        for step in &scenario.steps {
            write_step(&mut out, step);
        }
    }
    out
}

/// Write the conservative starter phase used by every importer.
pub(crate) fn write_default_phases(out: &mut String) {
    let _ = writeln!(out, "phases:");
    let _ = writeln!(out, "  - name: \"default\"");
    let _ = writeln!(out, "    executor: \"constant-arrival-rate\"");
    let _ = writeln!(out, "    rate: 10");
    let _ = writeln!(out, "    duration: \"30s\"");
    let _ = writeln!(out);
}

fn write_step(out: &mut String, step: &ImportedStep) {
    let _ = writeln!(out, "      - name: {}", yaml_quote(&step.name));
    let _ = writeln!(
        out,
        "        {}: {}",
        step.method.yaml_key(),
        yaml_quote(&step.path)
    );
    if !step.headers.is_empty() {
        let _ = writeln!(out, "        headers:");
        for (k, v) in &step.headers {
            let _ = writeln!(out, "          {}: {}", yaml_quote(k), yaml_quote(v));
        }
    }
    match &step.body {
        Some(ImportedBody::Json(value)) => {
            let _ = writeln!(out, "        json:");
            write_yaml_value(out, value, 10);
        }
        Some(ImportedBody::Raw(raw)) => {
            let _ = writeln!(out, "        body: {}", yaml_quote(raw));
        }
        None => {}
    }
    if !step.checks.is_empty() {
        let _ = writeln!(out, "        checks:");
        for check in &step.checks {
            let _ = writeln!(out, "          - {check}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn uncommon_secret_headers_and_json_fields_are_rewritten() {
        let mut env = BTreeSet::new();
        for (name, value, want) in [
            ("Authorization", "Bearer abc", "Bearer ${AUTH_TOKEN}"),
            ("X-Vendor-Token", "abc", "${X_VENDOR_TOKEN}"),
            ("X-Vendor-Token", "${MY_TOKEN}", "${MY_TOKEN}"),
            ("Accept", "text/plain", "text/plain"),
        ] {
            let mut v = value.to_string();
            rewrite_secret_header(name, &mut v, &mut env);
            assert_eq!(v, want);
        }
        let mut body = json!({ "user": "a", "nested": [{ "password": "p" }], "max_tokens": 5 });
        rewrite_secret_json(&mut body, &mut env);
        assert_eq!(
            body,
            json!({ "user": "a", "nested": [{ "password": "${PASSWORD}" }], "max_tokens": 5 })
        );
        assert!(env.contains("X_VENDOR_TOKEN") && env.contains("PASSWORD"));
    }

    #[test]
    fn env_names_and_unique_names() {
        assert_eq!(env_var_name("9 lives-key"), "_9_LIVES_KEY");
        let mut used = BTreeSet::new();
        assert_eq!(unique_name(" a ", "x", &mut used), "a");
        assert_eq!(unique_name("a", "x", &mut used), "a (2)");
        assert_eq!(unique_name("", "x", &mut used), "x");
        let mut env = BTreeSet::new();
        collect_env_vars("${A_1}/${bad}/${9X}/${B", &mut env);
        assert_eq!(env.into_iter().collect::<Vec<_>>(), ["A_1"]);
    }
}
