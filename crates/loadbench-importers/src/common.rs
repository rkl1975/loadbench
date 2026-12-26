//! YAML rendering and secret rewriting shared by collection importers.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

use serde_json::Value;

/// Default maximum local file size accepted by HAR and Postman importers (16 MiB).
pub(crate) const MAX_IMPORTER_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub(crate) enum BoundedReadError {
    NotRegularFile,
    TooLarge { max_bytes: u64 },
    Io(std::io::Error),
}

/// Read a regular UTF-8 file from disk up to `max_bytes`.
///
/// Checks `metadata(path)?.is_file()` before opening so Unix FIFOs cannot block indefinitely,
/// re-checks `is_file()` and `len()` on the opened descriptor to close TOCTOU swaps, and bounds
/// the read with `take(max_bytes + 1)` to catch growing or pseudo-files.
pub(crate) fn read_bounded_utf8_file(
    path: &Path,
    max_bytes: u64,
) -> Result<String, BoundedReadError> {
    if !std::fs::metadata(path)
        .map_err(BoundedReadError::Io)?
        .is_file()
    {
        return Err(BoundedReadError::NotRegularFile);
    }
    let file = std::fs::File::open(path).map_err(BoundedReadError::Io)?;
    let meta = file.metadata().map_err(BoundedReadError::Io)?;
    if !meta.is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    if meta.len() > max_bytes {
        return Err(BoundedReadError::TooLarge { max_bytes });
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(BoundedReadError::Io)?;
    if buf.len() as u64 > max_bytes {
        return Err(BoundedReadError::TooLarge { max_bytes });
    }
    String::from_utf8(buf)
        .map_err(|e| BoundedReadError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
}

impl BoundedReadError {
    pub(crate) fn into_io(self, path: &Path) -> std::io::Error {
        match self {
            Self::NotRegularFile => std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("'{}' is not a regular file", path.display()),
            ),
            Self::TooLarge { max_bytes } => std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "'{}' exceeds maximum size of {max_bytes} bytes",
                    path.display()
                ),
            ),
            Self::Io(err) => err,
        }
    }
}

use super::curl::{
    HttpMethod, env_var_name, rewrite_sensitive_header, write_yaml_value, yaml_quote,
};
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

/// Return `base` if unused, or `base_2`, `base_3`, ... until an unused name is found.
pub(crate) fn deduplicate_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

/// Normalize an arbitrary label into a lowercase ASCII snake_case identifier.
pub(crate) fn sanitize_identifier(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    out.trim_matches('_').to_string()
}

/// Normalize an arbitrary label into an uppercase ASCII `ENV_VAR`-style name, returning
/// `empty_fallback` when no ASCII alphanumeric characters remain.
pub(crate) fn sanitize_env_name(raw: &str, empty_fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        empty_fallback.to_string()
    } else {
        trimmed.to_string()
    }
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
#[path = "common_tests.rs"]
mod tests;
