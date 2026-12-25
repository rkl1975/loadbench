//! Variable extraction and response assertion configuration types.

use serde::{Deserialize, Deserializer, Serialize};

/// Where an extracted variable is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractSource {
    /// RFC 9535 JSONPath over the JSON response body.
    JsonPath(String),
    /// HTTP response header (case-insensitive).
    Header(String),
    /// gRPC response metadata or trailer key (case-insensitive).
    GrpcMetadata(String),
}

/// Variable extraction specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractConfig {
    pub source: ExtractSource,
    pub secret: bool,
}

impl ExtractConfig {
    /// Extract via RFC 9535 JSONPath.
    #[must_use]
    pub fn json_path(path: impl Into<String>, secret: bool) -> Self {
        Self {
            source: ExtractSource::JsonPath(path.into()),
            secret,
        }
    }

    /// Returns `true` if the extracted value must be tainted: explicitly marked `secret`, or the
    /// variable name or header/metadata key looks sensitive.
    #[must_use]
    pub fn is_secret(&self, var_name: &str) -> bool {
        use crate::safety::{is_sensitive_field_name, is_sensitive_header_name};
        let sensitive =
            |name: &str| is_sensitive_header_name(name) || is_sensitive_field_name(name);
        self.secret
            || is_sensitive_field_name(var_name)
            || match &self.source {
                ExtractSource::JsonPath(_) => false,
                ExtractSource::Header(name) | ExtractSource::GrpcMetadata(name) => sensitive(name),
            }
    }
}

impl Serialize for ExtractConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct as _;
        let (key, value) = match &self.source {
            ExtractSource::JsonPath(v) => ("path", v),
            ExtractSource::Header(v) => ("header", v),
            ExtractSource::GrpcMetadata(v) => ("grpc_metadata", v),
        };
        let mut out = serializer.serialize_struct("ExtractConfig", 2)?;
        out.serialize_field(key, value)?;
        out.serialize_field("secret", &self.secret)?;
        out.end()
    }
}

impl<'de> Deserialize<'de> for ExtractConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Shorthand(String),
            Detailed(Detailed),
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Detailed {
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            header: Option<String>,
            #[serde(default)]
            grpc_metadata: Option<String>,
            #[serde(default)]
            secret: bool,
        }

        match Helper::deserialize(deserializer)? {
            Helper::Shorthand(path) => Ok(Self::json_path(path, false)),
            Helper::Detailed(d) => {
                let source = match (d.path, d.header, d.grpc_metadata) {
                    (Some(v), None, None) => ExtractSource::JsonPath(v),
                    (None, Some(v), None) => ExtractSource::Header(v),
                    (None, None, Some(v)) => ExtractSource::GrpcMetadata(v),
                    _ => {
                        return Err(serde::de::Error::custom(
                            "extract must specify exactly one of 'path', 'header', or 'grpc_metadata'",
                        ));
                    }
                };
                Ok(Self {
                    source,
                    secret: d.secret,
                })
            }
        }
    }
}

/// Typed response assertion (HTTP status, gRPC status, SSE event count, and/or RFC 9535 JSONPath check).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckConfig {
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub grpc_status: Option<u16>,
    #[serde(default)]
    pub min_events: Option<usize>,
    #[serde(default)]
    pub max_events: Option<usize>,
    #[serde(default)]
    pub min_messages: Option<usize>,
    #[serde(default)]
    pub max_messages: Option<usize>,
    /// Fail when a GraphQL response carries application errors.
    #[serde(default)]
    pub graphql_no_errors: Option<bool>,
    #[serde(default)]
    pub jsonpath: Option<String>,
    #[serde(default)]
    pub min_len: Option<usize>,
    #[serde(default)]
    pub max_len: Option<usize>,
    #[serde(default)]
    pub min_matches: Option<usize>,
    #[serde(default)]
    pub max_matches: Option<usize>,
}
