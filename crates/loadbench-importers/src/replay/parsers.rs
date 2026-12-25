//! Streaming format-specific trace parsers (HAR, NDJSON, OTLP) and timestamp helpers.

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

mod har;
mod ndjson;
mod otlp;
mod timestamps;

pub(super) use har::read_har;
pub(super) use ndjson::read_ndjson;
pub(super) use otlp::read_otlp;

#[cfg(test)]
pub(super) use timestamps::{parse_nginx_local_nanos, parse_timestamp_str};
