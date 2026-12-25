//! Streaming NDJSON access-log parser.

use std::io::{BufRead, Read};

use serde_json::Value;

use super::super::reader::{Collector, RawRecord};
use super::super::types::ReplayReadError;
use super::timestamps::parse_timestamp_value;

pub(in crate::replay) fn read_ndjson<R: BufRead>(
    mut reader: R,
    collector: &mut Collector<'_>,
) -> Result<(), ReplayReadError> {
    let max = collector.limits.max_line_bytes;
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        let n = (&mut reader)
            .take(max as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if line.len() > max && !line.ends_with(b"\n") {
            // Oversized line: discard the rest of it without buffering.
            let mut scratch: Vec<u8> = Vec::new();
            loop {
                scratch.clear();
                let m = (&mut reader)
                    .take(64 * 1024)
                    .read_until(b'\n', &mut scratch)?;
                if m == 0 || scratch.ends_with(b"\n") {
                    break;
                }
            }
            if collector.invalid().is_break() {
                return Ok(());
            }
            continue;
        }
        let text = line.trim_ascii();
        if text.is_empty() {
            continue;
        }
        let flow = match serde_json::from_slice::<Value>(text) {
            Ok(Value::Object(obj)) => match ndjson_to_raw(&obj) {
                Some(raw) => collector.push(raw),
                None => collector.invalid(),
            },
            _ => collector.invalid(),
        };
        if flow.is_break() {
            return Ok(());
        }
    }
}

fn first_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        obj.get(*k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "-")
    })
}

const TS_KEYS: &[&str] = &[
    "start_time",
    "time_iso8601",
    "@timestamp",
    "timestamp",
    "time",
    "ts",
    "msec",
    "time_local",
];

fn ndjson_to_raw(obj: &serde_json::Map<String, Value>) -> Option<RawRecord> {
    let ts_nanos = TS_KEYS
        .iter()
        .find_map(|k| obj.get(*k).and_then(parse_timestamp_value));

    let request_line = first_str(obj, &["request", "req"]);
    let mut tokens = request_line.into_iter().flat_map(str::split_whitespace);
    let line_method = tokens.next();
    let line_target = tokens.next();
    let method = first_str(obj, &["method", "request_method"])
        .or(line_method)
        .map(str::to_string);

    let full = first_str(obj, &["url", "request_url", "full_url"]).filter(|u| u.contains("://"));
    let url = if let Some(full) = full {
        Some(full.to_string())
    } else {
        let mut path = first_str(
            obj,
            &[
                "request_uri",
                "path",
                "x_envoy_original_path",
                "uri",
                "request_path",
            ],
        )
        .or(line_target)
        .map(str::to_string)?;
        if !path.contains('?')
            && let Some(q) = first_str(obj, &["args", "query_string"])
        {
            path.push('?');
            path.push_str(q.trim_start_matches('?'));
        }
        if path.contains("://") {
            Some(path)
        } else {
            let host = first_str(
                obj,
                &[
                    "authority",
                    ":authority",
                    "host",
                    "http_host",
                    "server_name",
                ],
            );
            match host {
                Some(host) => {
                    let scheme = first_str(obj, &["scheme", "x_forwarded_proto"]).unwrap_or("http");
                    let sep = if path.starts_with('/') { "" } else { "/" };
                    Some(format!("{scheme}://{host}{sep}{path}"))
                }
                None => Some(path),
            }
        }
    };

    let mut headers = Vec::new();
    for key in ["headers", "request_headers"] {
        if let Some(Value::Object(map)) = obj.get(key) {
            for (name, value) in map {
                match value {
                    Value::String(s) => headers.push((name.clone(), s.clone())),
                    Value::Array(items) => {
                        let joined: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                        if !joined.is_empty() {
                            headers.push((name.clone(), joined.join(", ")));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    for (key, value) in obj {
        let Some(text) = value.as_str() else { continue };
        let name = match key.as_str() {
            "http_host" | "http_content_length" => continue,
            "authorization" | "cookie" | "referer" | "x_forwarded_for" | "x_api_key"
            | "user_agent" | "content_type" => key.replace('_', "-"),
            "request_id" => "x-request-id".to_string(),
            k => match k.strip_prefix("http_") {
                Some(rest) if !rest.is_empty() => rest.replace('_', "-"),
                _ => continue,
            },
        };
        if text != "-" && !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            headers.push((name, text.to_string()));
        }
    }

    let body = first_str(obj, &["request_body", "body"]).map(|b| b.as_bytes().to_vec());
    Some(RawRecord {
        ts_nanos,
        method,
        url,
        headers,
        body,
    })
}
