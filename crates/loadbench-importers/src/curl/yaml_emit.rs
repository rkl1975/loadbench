//! YAML rendering helpers for `cURL` imports and shared importer formatting.

use std::fmt::Write as _;

use serde_json::Value;

use super::HttpMethod;

pub(crate) fn yaml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{}\"", s.replace('"', "\\\"")))
}

pub(super) fn render_yaml(
    target: &str,
    host: &str,
    method: HttpMethod,
    path_and_query: &str,
    headers: &[(String, String)],
    json_body: Option<&Value>,
    raw_body: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "version: \"1\"");
    let _ = writeln!(out, "kind: \"http\"");
    let _ = writeln!(out, "target: {}", yaml_quote(target));
    let _ = writeln!(out);
    let _ = writeln!(out, "safety:");
    let _ = writeln!(out, "  allow_hosts: [{}]", yaml_quote(host));
    let _ = writeln!(out);
    let _ = writeln!(out, "phases:");
    let _ = writeln!(out, "  - name: \"default\"");
    let _ = writeln!(out, "    executor: \"constant-arrival-rate\"");
    let _ = writeln!(out, "    rate: 10");
    let _ = writeln!(out, "    duration: \"30s\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "scenarios:");
    let _ = writeln!(out, "  - name: \"imported_curl\"");
    let _ = writeln!(out, "    steps:");
    let _ = writeln!(out, "      - name: \"request_1\"");
    let _ = writeln!(
        out,
        "        {}: {}",
        method.yaml_key(),
        yaml_quote(path_and_query)
    );

    if !headers.is_empty() {
        let _ = writeln!(out, "        headers:");
        for (k, v) in headers {
            let _ = writeln!(out, "          {}: {}", yaml_quote(k), yaml_quote(v));
        }
    }

    if let Some(json_val) = json_body {
        let _ = writeln!(out, "        json:");
        write_yaml_value(&mut out, json_val, 10);
    } else if let Some(body) = raw_body {
        let _ = writeln!(out, "        body: {}", yaml_quote(body));
    }

    out
}

pub(crate) fn write_yaml_value(out: &mut String, val: &Value, indent: usize) {
    let pad = " ".repeat(indent);
    match val {
        Value::Null => {
            let _ = writeln!(out, "{pad}null");
        }
        Value::Bool(b) => {
            let _ = writeln!(out, "{pad}{b}");
        }
        Value::Number(n) => {
            let _ = writeln!(out, "{pad}{n}");
        }
        Value::String(s) => {
            let _ = writeln!(out, "{pad}{}", yaml_quote(s));
        }
        Value::Array(items) => {
            if items.is_empty() {
                let _ = writeln!(out, "{pad}[]");
            } else {
                for item in items {
                    match item {
                        Value::Object(_) | Value::Array(_) => {
                            let _ = writeln!(out, "{pad}-");
                            write_yaml_value(out, item, indent + 2);
                        }
                        scalar => {
                            let _ = writeln!(out, "{pad}- {}", format_scalar(scalar));
                        }
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                let _ = writeln!(out, "{pad}{{}}");
            } else {
                for (k, v) in map {
                    match v {
                        Value::Object(m) if !m.is_empty() => {
                            let _ = writeln!(out, "{pad}{}:", yaml_quote(k));
                            write_yaml_value(out, v, indent + 2);
                        }
                        Value::Array(a) if !a.is_empty() => {
                            let _ = writeln!(out, "{pad}{}:", yaml_quote(k));
                            write_yaml_value(out, v, indent + 2);
                        }
                        Value::Object(_) => {
                            let _ = writeln!(out, "{pad}{}: {{}}", yaml_quote(k));
                        }
                        Value::Array(_) => {
                            let _ = writeln!(out, "{pad}{}: []", yaml_quote(k));
                        }
                        scalar => {
                            let _ =
                                writeln!(out, "{pad}{}: {}", yaml_quote(k), format_scalar(scalar));
                        }
                    }
                }
            }
        }
    }
}

fn format_scalar(val: &Value) -> String {
    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => yaml_quote(s),
        _ => unreachable!("format_scalar called with non-scalar"),
    }
}
