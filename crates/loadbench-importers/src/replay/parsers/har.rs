//! Streaming HAR 1.2 trace parser.

use std::fmt;
use std::io::Read;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::super::reader::{Collector, RawRecord, STOP, map_json_err};
use super::super::types::ReplayReadError;
use super::timestamps::parse_timestamp_str;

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

pub(in crate::replay) fn read_har<R: Read>(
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
