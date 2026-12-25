//! Streaming OTLP/HTTP trace JSON parser.

use std::collections::BTreeMap;
use std::fmt;
use std::io::BufRead;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use super::super::reader::{Collector, RawRecord, STOP, map_json_err};
use super::super::types::ReplayReadError;

#[derive(Debug, Deserialize)]
struct OtlpSpan {
    #[serde(rename = "startTimeUnixNano", alias = "start_time_unix_nano", default)]
    start: Option<Value>,
    #[serde(default)]
    kind: Option<Value>,
    #[serde(default)]
    attributes: Vec<OtlpKeyValue>,
}

#[derive(Debug, Deserialize)]
struct OtlpKeyValue {
    key: String,
    #[serde(default)]
    value: Value,
}

pub(in crate::replay) fn read_otlp<R: BufRead>(
    mut reader: R,
    collector: &mut Collector<'_>,
) -> Result<(), ReplayReadError> {
    loop {
        // Skip whitespace between concatenated documents; stop cleanly at EOF.
        loop {
            let buf = reader.fill_buf()?;
            if buf.is_empty() {
                return Ok(());
            }
            let skip = buf.iter().take_while(|b| b.is_ascii_whitespace()).count();
            let all = skip == buf.len();
            reader.consume(skip);
            if !all {
                break;
            }
        }
        let mut de = serde_json::Deserializer::from_reader(&mut reader);
        OtlpRootSeed(collector)
            .deserialize(&mut de)
            .map_err(|e| map_json_err("OTLP JSON", e))?;
    }
}

struct OtlpRootSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpResourceListSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpResourceSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpScopeListSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpScopeSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpSpanListSeed<'a, 'b>(&'a mut Collector<'b>);

seed_impl!(OtlpRootSeed, deserialize_map);
seed_impl!(OtlpResourceListSeed, deserialize_seq);
seed_impl!(OtlpResourceSeed, deserialize_map);
seed_impl!(OtlpScopeListSeed, deserialize_seq);
seed_impl!(OtlpScopeSeed, deserialize_map);
seed_impl!(OtlpSpanListSeed, deserialize_seq);

macro_rules! map_visitor {
    ($seed:ident, $what:literal, [$($key:literal),+] => $child:ident) => {
        impl<'de> Visitor<'de> for $seed<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($what)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                while let Some(key) = map.next_key::<String>()? {
                    if matches!(key.as_str(), $($key)|+) {
                        map.next_value_seed($child(&mut *self.0))?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(())
            }
        }
    };
}
macro_rules! seq_visitor {
    ($seed:ident, $what:literal => $child:ident) => {
        impl<'de> Visitor<'de> for $seed<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($what)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                while seq.next_element_seed($child(&mut *self.0))?.is_some() {}
                Ok(())
            }
        }
    };
}

map_visitor!(OtlpRootSeed, "an OTLP trace document", ["resourceSpans", "resource_spans"] => OtlpResourceListSeed);
seq_visitor!(OtlpResourceListSeed, "an array of resourceSpans" => OtlpResourceSeed);
map_visitor!(OtlpResourceSeed, "a resourceSpans object", [
    "scopeSpans",
    "scope_spans",
    "instrumentationLibrarySpans",
    "instrumentation_library_spans"
] => OtlpScopeListSeed);
seq_visitor!(OtlpScopeListSeed, "an array of scopeSpans" => OtlpScopeSeed);
map_visitor!(OtlpScopeSeed, "a scopeSpans object", ["spans"] => OtlpSpanListSeed);

impl<'de> Visitor<'de> for OtlpSpanListSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of spans")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(span) = seq.next_element::<OtlpSpan>()? {
            let flow = match otlp_span_to_raw(span) {
                SpanOutcome::Record(raw) => self.0.push(raw),
                SpanOutcome::Filtered => self.0.filtered(),
            };
            if flow.is_break() {
                return Err(A::Error::custom(STOP));
            }
        }
        Ok(())
    }
}

enum SpanOutcome {
    Record(RawRecord),
    Filtered,
}

fn otlp_any_to_string(value: &Value) -> Option<String> {
    match value {
        Value::Object(obj) => {
            if let Some(s) = obj.get("stringValue").and_then(Value::as_str) {
                return Some(s.to_string());
            }
            for key in ["intValue", "doubleValue", "boolValue"] {
                match obj.get(key) {
                    Some(Value::String(s)) => return Some(s.clone()),
                    Some(Value::Null) | None => {}
                    Some(other) => return Some(other.to_string()),
                }
            }
            let items = obj.get("arrayValue")?.get("values")?.as_array()?;
            let parts: Vec<String> = items.iter().filter_map(otlp_any_to_string).collect();
            (!parts.is_empty()).then(|| parts.join(", "))
        }
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn otlp_span_to_raw(span: OtlpSpan) -> SpanOutcome {
    let is_server = match &span.kind {
        None | Some(Value::Null) => true,
        Some(Value::Number(n)) => matches!(n.as_u64(), Some(0 | 2)),
        Some(Value::String(s)) => matches!(
            s.as_str(),
            "SPAN_KIND_UNSPECIFIED" | "SPAN_KIND_SERVER" | "SERVER"
        ),
        Some(_) => false,
    };
    if !is_server {
        return SpanOutcome::Filtered;
    }
    let attrs: BTreeMap<&str, String> = span
        .attributes
        .iter()
        .filter_map(|kv| otlp_any_to_string(&kv.value).map(|v| (kv.key.as_str(), v)))
        .collect();
    let get = |keys: &[&str]| keys.iter().find_map(|k| attrs.get(k).cloned());

    let Some(method) = get(&["http.request.method", "http.method"]) else {
        return SpanOutcome::Filtered;
    };

    let url = match get(&["url.full", "http.url"]) {
        Some(full) if full.contains("://") => Some(full),
        _ => {
            let mut path = get(&["url.path", "http.target"]).or_else(|| get(&["url.full"]));
            if let Some(p) = path.as_mut()
                && !p.contains('?')
                && let Some(q) = get(&["url.query"])
            {
                p.push('?');
                p.push_str(q.trim_start_matches('?'));
            }
            match (
                path,
                get(&[
                    "server.address",
                    "http.host",
                    "net.host.name",
                    "http.server_name",
                ]),
            ) {
                (Some(p), Some(host)) => {
                    let scheme =
                        get(&["url.scheme", "http.scheme"]).unwrap_or_else(|| "http".into());
                    let host = match get(&["server.port", "net.host.port"]) {
                        Some(port) if !host.contains(':') => format!("{host}:{port}"),
                        _ => host,
                    };
                    let sep = if p.starts_with('/') { "" } else { "/" };
                    Some(format!("{scheme}://{host}{sep}{p}"))
                }
                (path, _) => path,
            }
        }
    };

    let headers = attrs
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix("http.request.header.")
                .map(|name| (name.replace('_', "-"), v.clone()))
        })
        .collect();

    let ts_nanos = match span.start.as_ref() {
        Some(Value::String(s)) => s.trim().parse::<i128>().ok(),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from)),
        _ => None,
    };
    SpanOutcome::Record(RawRecord {
        ts_nanos,
        method: Some(method),
        url,
        headers,
        body: None,
    })
}
