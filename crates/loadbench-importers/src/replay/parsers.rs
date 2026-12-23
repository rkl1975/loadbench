use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, Read};

use serde::Deserialize;
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use super::reader::{Collector, RawRecord, STOP, map_json_err};
use super::types::ReplayReadError;

// ---------------------------------------------------------------------------------------------
// HAR 1.2
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct HarEntry {
    #[serde(rename = "startedDateTime", default)]
    started: Option<String>,
    #[serde(default)]
    request: Option<HarRequest>,
}

#[derive(Debug, Deserialize)]
struct HarRequest {
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    headers: Vec<HarHeader>,
    #[serde(rename = "postData", default)]
    post_data: Option<HarPostData>,
}

#[derive(Debug, Deserialize)]
struct HarHeader {
    name: String,
    #[serde(default)]
    value: String,
}

#[derive(Debug, Deserialize)]
struct HarPostData {
    #[serde(rename = "mimeType", default)]
    mime_type: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    params: Vec<HarPostParam>,
}

#[derive(Debug, Deserialize)]
struct HarPostParam {
    name: String,
    #[serde(default)]
    value: String,
}

pub(super) fn read_har<R: Read>(
    reader: R,
    collector: &mut Collector<'_>,
) -> Result<(), ReplayReadError> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    let result = HarRootSeed(collector).deserialize(&mut de);
    match result {
        Ok(()) => Ok(()),
        Err(err) => Err(map_json_err("HAR", err)),
    }
}

struct HarRootSeed<'a, 'b>(&'a mut Collector<'b>);
struct HarLogSeed<'a, 'b>(&'a mut Collector<'b>);
struct HarEntriesSeed<'a, 'b>(&'a mut Collector<'b>);

macro_rules! seed_impl {
    ($seed:ident, $method:ident) => {
        impl<'de> DeserializeSeed<'de> for $seed<'_, '_> {
            type Value = ();
            fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
                d.$method(self)
            }
        }
    };
}
seed_impl!(HarRootSeed, deserialize_map);
seed_impl!(HarLogSeed, deserialize_map);
seed_impl!(HarEntriesSeed, deserialize_seq);

impl<'de> Visitor<'de> for HarRootSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a HAR document object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "log" {
                map.next_value_seed(HarLogSeed(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

impl<'de> Visitor<'de> for HarLogSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a HAR `log` object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "entries" {
                map.next_value_seed(HarEntriesSeed(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

impl<'de> Visitor<'de> for HarEntriesSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of HAR entries")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(entry) = seq.next_element::<HarEntry>()? {
            let flow = match har_entry_to_raw(entry) {
                Some(raw) => self.0.push(raw),
                None => self.0.invalid(),
            };
            if flow.is_break() {
                return Err(A::Error::custom(STOP));
            }
        }
        Ok(())
    }
}

fn is_form_urlencoded_content_type(value: &str) -> bool {
    value.split(';').next().is_some_and(|mime| {
        mime.trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    })
}

fn har_entry_to_raw(entry: HarEntry) -> Option<RawRecord> {
    let request = entry.request?;
    let mut headers: Vec<(String, String)> = request
        .headers
        .into_iter()
        .filter(|h| !h.name.starts_with(':') && !h.name.is_empty())
        .map(|h| (h.name, h.value))
        .collect();
    let mut body = None;
    if let Some(post) = request.post_data {
        if let Some(mime) = post.mime_type.filter(|m| !m.is_empty())
            && !headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        {
            headers.push(("content-type".to_string(), mime));
        }
        let form_urlencoded = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .is_some_and(|(_, value)| is_form_urlencoded_content_type(value));
        body = match post.text.filter(|text| !text.is_empty()) {
            Some(text) => Some(text.into_bytes()),
            None if form_urlencoded && !post.params.is_empty() => Some(
                url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(post.params.iter().map(|p| (&p.name, &p.value)))
                    .finish()
                    .into_bytes(),
            ),
            None => None,
        };
    }
    Some(RawRecord {
        ts_nanos: entry.started.as_deref().and_then(parse_timestamp_str),
        method: request.method,
        url: request.url,
        headers,
        body,
    })
}

// ---------------------------------------------------------------------------------------------
// NDJSON access logs
// ---------------------------------------------------------------------------------------------

pub(super) fn read_ndjson<R: BufRead>(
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

// ---------------------------------------------------------------------------------------------
// OTLP/HTTP trace JSON
// ---------------------------------------------------------------------------------------------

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

pub(super) fn read_otlp<R: BufRead>(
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

// ---------------------------------------------------------------------------------------------
// Timestamps (no chrono/time dependency)
// ---------------------------------------------------------------------------------------------

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
pub(super) fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

fn is_leap_year(y: i64) -> bool {
    (y.rem_euclid(4) == 0 && y.rem_euclid(100) != 0) || y.rem_euclid(400) == 0
}

fn days_in_month(y: i64, mo: u32) -> Option<u32> {
    match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(y) { 29 } else { 28 }),
        _ => None,
    }
}

fn civil_to_nanos(
    y: i64,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    frac_nanos: u32,
) -> Option<i128> {
    let max_day = days_in_month(y, mo)?;
    if !(1..=max_day).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let days = i128::from(days_from_civil(y, mo, d)?);
    let secs = days * 86_400 + i128::from(h) * 3600 + i128::from(mi) * 60 + i128::from(s);
    Some(secs * 1_000_000_000 + i128::from(frac_nanos))
}

fn parse_offset_secs(s: &str) -> Option<i128> {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let sign: i128 = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = s[1..].chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 2 || digits.len() > 4 {
        return None;
    }
    let hours: i128 = digits[..2].parse().ok()?;
    let mins: i128 = if digits.len() == 4 {
        digits[2..].parse().ok()?
    } else {
        0
    };
    Some(sign * (hours * 3600 + mins * 60))
}

/// Parse an RFC 3339 / ISO 8601 timestamp (`T` or space separator, optional fraction, optional
/// offset, default UTC) into nanoseconds since the Unix epoch.
pub(super) fn parse_iso8601_nanos(s: &str) -> Option<i128> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let num = |a: usize, z: usize| s.get(a..z)?.parse::<u32>().ok();
    let y = i64::from(num(0, 4)?);
    let (mo, d, h, mi, sec) = (
        num(5, 7)?,
        num(8, 10)?,
        num(11, 13)?,
        num(14, 16)?,
        num(17, 19)?,
    );
    let mut idx = 19;
    let mut frac = 0u32;
    if b.get(idx) == Some(&b'.') {
        let digits: String = s[idx + 1..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if digits.is_empty() {
            return None;
        }
        let mut padded = digits.chars().take(9).collect::<String>();
        while padded.len() < 9 {
            padded.push('0');
        }
        frac = padded.parse().ok()?;
        idx += 1 + digits.len();
    }
    let offset = parse_offset_secs(&s[idx..])?;
    Some(civil_to_nanos(y, mo, d, h, mi, sec, frac)? - offset * 1_000_000_000)
}

/// Parse Nginx `$time_local` (`10/Oct/2000:13:55:36 -0700`).
pub(super) fn parse_nginx_local_nanos(s: &str) -> Option<i128> {
    let s = s.trim();
    let (date, zone) = s.split_once(' ').unwrap_or((s, "+0000"));
    let mut parts = date.splitn(4, [':', '/']);
    let day: u32 = parts.next()?.parse().ok()?;
    let month = match parts.next()?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    if !(1900..=9999).contains(&year) {
        return None;
    }
    let mut clock = parts.next()?.split(':');
    let h: u32 = clock.next()?.parse().ok()?;
    let mi: u32 = clock.next()?.parse().ok()?;
    let sec: u32 = clock.next()?.parse().ok()?;
    let offset = parse_offset_secs(zone)?;
    Some(civil_to_nanos(year, month, day, h, mi, sec, 0)? - offset * 1_000_000_000)
}

/// Convert a bare epoch number to nanoseconds, choosing seconds / ms / us / ns by magnitude.
fn epoch_number_to_nanos(value: f64) -> Option<i128> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let scale: i128 = if value < 1e11 {
        1_000_000_000
    } else if value < 1e14 {
        1_000_000
    } else if value < 1e17 {
        1_000
    } else {
        1
    };
    // Split integer and fractional parts: `value * 1e9` would lose sub-microsecond precision.
    let whole = value.trunc();
    let frac = value - whole;
    Some(whole as i128 * scale + (frac * scale as f64).round() as i128)
}

pub(super) fn parse_timestamp_str(s: &str) -> Option<i128> {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    if let Some(n) = parse_iso8601_nanos(s) {
        return Some(n);
    }
    if let Ok(int) = s.parse::<i128>() {
        return epoch_number_to_nanos(int as f64).map(|approx| {
            // Keep exact integer precision for nanosecond epochs.
            if int >= 100_000_000_000_000_000 {
                int
            } else {
                approx
            }
        });
    }
    if let Ok(f) = s.parse::<f64>() {
        return epoch_number_to_nanos(f);
    }
    parse_nginx_local_nanos(s)
}

fn parse_timestamp_value(value: &Value) -> Option<i128> {
    match value {
        Value::String(s) => parse_timestamp_str(s),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i >= 100_000_000_000_000_000 {
                    return Some(i128::from(i));
                }
                return epoch_number_to_nanos(i as f64);
            }
            epoch_number_to_nanos(n.as_f64()?)
        }
        _ => None,
    }
}
