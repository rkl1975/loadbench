//! Template conversion, URL splitting, and query encoding helpers for collection importers.

use std::collections::BTreeSet;

use loadbench_core::safety::{is_sensitive_field_name, is_sensitive_header_name};
use loadbench_core::util::text::percent_decode_lenient;

use super::types::CollectionImportError;
use crate::common::strip_userinfo;
use crate::curl::{env_var_name, parse_url};

/// Convert `{{ var }}` / `{% tag %}` collection templates into `${ENV_VAR}` placeholders.
///
/// Collection variable *values* are never inlined: they routinely hold credentials under
/// innocuous names.
pub(super) fn convert_templates(raw: &str, env_vars: &mut BTreeSet<String>) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    loop {
        let next = [("{{", "}}"), ("{%", "%}")]
            .into_iter()
            .filter_map(|(open, close)| rest.find(open).map(|at| (at, open, close)))
            .min();
        let Some((at, open, close)) = next else { break };
        let inner_start = at + open.len();
        let Some(len) = rest[inner_start..].find(close) else {
            break;
        };
        out.push_str(&rest[..at]);
        let inner = rest[inner_start..inner_start + len].trim();
        let name = inner
            .strip_prefix("_.")
            .unwrap_or(inner)
            .trim_start_matches('$')
            .split(|c: char| c.is_whitespace() || c == '|')
            .next()
            .unwrap_or_default();
        let var = if name.is_empty() {
            "VALUE".to_string()
        } else {
            env_var_name(name)
        };
        out.push_str(&format!("${{{var}}}"));
        env_vars.insert(var);
        rest = &rest[inner_start + len + close.len()..];
    }
    // An unterminated `{{` would otherwise be parsed as a loadbench template.
    out.push_str(&rest.replace("{{", "{ {"));
    out
}

/// Split a converted URL into `(target, host, path, query)`, dropping userinfo.
pub(super) fn split_url(
    url: &str,
) -> Result<(String, Option<String>, String, Option<String>), CollectionImportError> {
    let url = url.split('#').next().unwrap_or(url).trim();
    if let Some(after) = url.strip_prefix("${") {
        let end = after
            .find('}')
            .ok_or_else(|| CollectionImportError::Invalid("malformed URL template".to_string()))?;
        let (target, rest) = url.split_at(2 + end + 1);
        // `${HOST}:8080/x` or `${A}${B}/x`: everything before the path belongs to the target.
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (suffix, tail) = rest.split_at(split);
        let (path, query) = match tail.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (tail, None),
        };
        let path = if path.is_empty() { "/" } else { path };
        return Ok((format!("{target}{suffix}"), None, path.to_string(), query));
    }
    let parsed = parse_url(url).map_err(|e| CollectionImportError::Invalid(e.to_string()))?;
    let target = strip_userinfo(&parsed.target);
    let host = (!parsed.host.contains("${")).then_some(parsed.host);
    Ok((target, host, parsed.path, parsed.query))
}

pub(super) fn decode_query_component(raw: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        if start > 0 {
            let segment = rest[..start].replace('+', " ");
            out.extend_from_slice(&percent_decode_lenient(&segment));
        }
        let Some(rel_end) = rest[start + 2..].find('}') else {
            let segment = rest[start..].replace('+', " ");
            out.extend_from_slice(&percent_decode_lenient(&segment));
            return String::from_utf8_lossy(&out).into_owned();
        };
        let end = start + 2 + rel_end;
        out.extend_from_slice(&rest.as_bytes()[start..=end]);
        rest = &rest[end + 1..];
    }
    if !rest.is_empty() {
        let segment = rest.replace('+', " ");
        out.extend_from_slice(&percent_decode_lenient(&segment));
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn encode(raw: &str) -> String {
    // Keep `${VAR}` placeholders intact; encode everything around them.
    let mut out = String::new();
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.extend(url::form_urlencoded::byte_serialize(
            &rest.as_bytes()[..start],
        ));
        let Some(end) = rest[start..].find('}') else {
            // Unterminated `${`: the prefix is already written, encode the remainder once.
            rest = &rest[start..];
            break;
        };
        out.push_str(&rest[start..=start + end]);
        rest = &rest[start + end + 1..];
    }
    out.extend(url::form_urlencoded::byte_serialize(rest.as_bytes()));
    out
}

/// Rewrite a named value to a placeholder when its name looks sensitive.
pub(super) fn rewrite_named(name: &str, value: String, env_vars: &mut BTreeSet<String>) -> String {
    let sensitive = is_sensitive_field_name(name) || is_sensitive_header_name(name);
    if sensitive && !value.is_empty() && !value.starts_with("${") {
        let var = env_var_name(name);
        env_vars.insert(var.clone());
        return format!("${{{var}}}");
    }
    value
}
