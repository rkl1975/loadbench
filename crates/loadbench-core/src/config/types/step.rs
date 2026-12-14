//! Per-step request, protocol (HTTP, gRPC, WS, SSE), extraction, and assertion config types.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::super::ConfigError;
use super::{
    AgenticLoopConfig, HooksConfig, LlmCustomPaths, LlmProfile, LlmRequestConfig, SpecKind,
};

/// HTTP transport selected by a step in a `kind: mixed` spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepProtocol {
    Http,
    Http3,
}

/// A single HTTP request step used in `scenarios`, `setup`, `teardown`, and `auth.step`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StepConfig {
    #[serde(default)]
    pub name: Option<String>,
    /// Base URL override for this step (`kind: mixed` scenario steps only).
    #[serde(default)]
    pub target: Option<String>,
    /// HTTP transport for this step (`kind: mixed` scenario steps only, default `http`).
    #[serde(default)]
    pub protocol: Option<StepProtocol>,
    #[serde(default)]
    pub get: Option<String>,
    #[serde(default)]
    pub post: Option<String>,
    #[serde(default)]
    pub put: Option<String>,
    #[serde(default)]
    pub patch: Option<String>,
    #[serde(default)]
    pub delete: Option<String>,
    #[serde(default)]
    pub head: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub json: Option<Value>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub grpc: Option<GrpcStepConfig>,
    #[serde(default)]
    pub ws: Option<WsStepConfig>,
    #[serde(default)]
    pub sse: Option<SseStepConfig>,
    #[serde(default)]
    pub hooks: Option<HooksConfig>,
    #[serde(default)]
    pub think_time: Option<String>,
    #[serde(default)]
    pub extract: BTreeMap<String, ExtractConfig>,
    #[serde(default)]
    pub checks: Vec<CheckConfig>,
}

/// gRPC call shape of a step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrpcMode {
    #[default]
    Unary,
    ServerStreaming,
    ClientStreaming,
    BidiStreaming,
}

impl GrpcMode {
    /// Returns `true` for every mode except unary.
    #[must_use]
    pub const fn is_streaming(self) -> bool {
        !matches!(self, Self::Unary)
    }

    /// Returns `true` when the client sends a stream of messages.
    #[must_use]
    pub const fn streams_requests(self) -> bool {
        matches!(self, Self::ClientStreaming | Self::BidiStreaming)
    }

    /// Returns `true` when the server sends a stream of messages.
    #[must_use]
    pub const fn streams_responses(self) -> bool {
        matches!(self, Self::ServerStreaming | Self::BidiStreaming)
    }
}

/// Upper bound on `max_messages` when rows are drawn from a `stream_feeder`.
pub const MAX_STREAM_FEEDER_MESSAGES: usize = 10_000;

/// Per-step dynamic gRPC invocation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GrpcStepConfig {
    /// Full gRPC method name (`"package.Service/Method"` or `"/package.Service/Method"`).
    pub method: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub json: Option<Value>,
    #[serde(default)]
    pub calls_per_connection: Option<usize>,
    #[serde(default)]
    pub mode: GrpcMode,
    /// Outbound messages for client/bidi streaming.
    #[serde(default)]
    pub messages: Vec<Value>,
    /// Feeder whose rows each render `json` into one outbound client/bidi message.
    #[serde(default)]
    pub stream_feeder: Option<String>,
    /// Delay between consecutive outbound messages.
    #[serde(default)]
    pub send_interval: Option<String>,
    /// Cap on received (server/bidi) messages, and on rows drawn from `stream_feeder`.
    #[serde(default)]
    pub max_messages: Option<usize>,
}

/// GraphQL operation executed by a subscription preset.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GraphQlRequestConfig {
    pub query: String,
    #[serde(default)]
    pub variables: Option<Value>,
    #[serde(default)]
    pub operation_name: Option<String>,
}

/// WebSocket subprotocols with built-in framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WsSubprotocol {
    #[serde(rename = "graphql-transport-ws")]
    GraphQlTransportWs,
}

/// SSE request presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsePreset {
    #[serde(rename = "graphql-sse")]
    GraphQlSse,
}

/// Per-step WebSocket frame/keepalive workload.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WsStepConfig {
    /// Upgrade path appended to `target` (defaults to `"/"`).
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub send_text: Option<String>,
    #[serde(default)]
    pub send_binary_base64: Option<String>,
    /// Number of frames sent per step execution (default `1`).
    #[serde(default)]
    pub frames: Option<usize>,
    #[serde(default)]
    pub ping_interval: Option<String>,
    #[serde(default)]
    pub send_interval: Option<String>,
    /// Run the step as a framed subscription instead of raw frames.
    #[serde(default)]
    pub subprotocol: Option<WsSubprotocol>,
    /// `connection_init` payload (string values under sensitive keys are redacted).
    #[serde(default)]
    pub connection_init: Option<Value>,
    #[serde(default)]
    pub graphql: Option<GraphQlRequestConfig>,
    /// Complete the subscription after this many `next` messages.
    #[serde(default)]
    pub max_events: Option<usize>,
}

fn default_true() -> bool {
    true
}

/// Per-step General SSE stream workload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SseStepConfig {
    /// HTTP method (`"GET"` or `"POST"`, default `"GET"`).
    #[serde(default)]
    pub method: Option<String>,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub json: Option<Value>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub max_events: Option<usize>,
    #[serde(default = "default_true")]
    pub collect_events: bool,
    #[serde(default)]
    pub preset: Option<SsePreset>,
    /// GraphQL operation sent by `preset: graphql-sse`.
    #[serde(default)]
    pub graphql: Option<GraphQlRequestConfig>,
    /// LLM provider wire format (requires the `llm` feature). Required for `custom_sse`.
    #[serde(default)]
    pub profile: Option<LlmProfile>,
    /// JSONPath selectors, required when and only when `profile: custom_sse`.
    #[serde(default)]
    pub custom: Option<LlmCustomPaths>,
    /// Provider request preset rendered per iteration (requires an LLM profile; exclusive with
    /// `json` / `body` / `preset`).
    #[serde(default)]
    pub llm: Option<LlmRequestConfig>,
    /// Multi-turn tool-calling loop (requires the `llm` feature and an `openai_chat` or
    /// `anthropic_messages` profile).
    #[serde(default)]
    pub agentic_loop: Option<AgenticLoopConfig>,
}

impl Default for SseStepConfig {
    fn default() -> Self {
        Self {
            method: None,
            path: String::new(),
            headers: BTreeMap::new(),
            json: None,
            body: None,
            max_events: None,
            collect_events: default_true(),
            preset: None,
            graphql: None,
            profile: None,
            custom: None,
            llm: None,
            agentic_loop: None,
        }
    }
}

impl StepConfig {
    /// Resolve the concrete protocol of this scenario step.
    ///
    /// Single-protocol specs return `spec_kind` unchanged. `kind: mixed` steps must define exactly
    /// one HTTP method, `grpc`, `ws`, or `sse` block; the result is never [`SpecKind::Mixed`].
    pub fn resolve_kind(
        &self,
        spec_kind: SpecKind,
        instance_path: &str,
    ) -> Result<SpecKind, ConfigError> {
        if spec_kind != SpecKind::Mixed {
            return Ok(spec_kind);
        }
        let has_http = [
            &self.get,
            &self.post,
            &self.put,
            &self.patch,
            &self.delete,
            &self.head,
        ]
        .into_iter()
        .any(Option::is_some);
        let kind = match (
            has_http,
            self.grpc.is_some(),
            self.ws.is_some(),
            self.sse.is_some(),
        ) {
            (true, false, false, false) => match self.protocol {
                Some(StepProtocol::Http3) => SpecKind::Http3,
                Some(StepProtocol::Http) | None => SpecKind::Http,
            },
            (false, true, false, false) => SpecKind::Grpc,
            (false, false, true, false) => SpecKind::Ws,
            (false, false, false, true) => SpecKind::Sse,
            _ => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: "step in a 'mixed' spec must define exactly one of an HTTP method, 'grpc', 'ws', or 'sse'".to_string(),
                });
            }
        };
        if self.protocol.is_some() && !has_http {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{instance_path}/protocol"),
                message: "'protocol' is only valid on HTTP method steps".to_string(),
            });
        }
        Ok(kind)
    }

    /// Base URL this step dials: its own `target`, else `default_target`.
    ///
    /// In a `kind: mixed` spec the default target is HTTP(S), so WebSocket steps that inherit it
    /// use the matching `ws`/`wss` scheme.
    #[must_use]
    pub fn effective_target(
        &self,
        spec_kind: SpecKind,
        step_kind: SpecKind,
        default_target: &str,
    ) -> String {
        if let Some(target) = &self.target {
            return target.clone();
        }
        if spec_kind == SpecKind::Mixed && step_kind == SpecKind::Ws {
            // URL schemes are case-insensitive; `Url::parse` accepts `HTTPS://`.
            let lower = default_target.to_ascii_lowercase();
            for (http, ws) in [("https://", "wss://"), ("http://", "ws://")] {
                if lower.starts_with(http) {
                    return format!("{ws}{}", &default_target[http.len()..]);
                }
            }
        }
        default_target.to_string()
    }

    /// Return the single configured `(METHOD, path_template)` for this step.
    pub fn http_method_and_path(
        &self,
        instance_path: &str,
    ) -> Result<(&'static str, &str), ConfigError> {
        let candidates = [
            ("GET", self.get.as_deref()),
            ("POST", self.post.as_deref()),
            ("PUT", self.put.as_deref()),
            ("PATCH", self.patch.as_deref()),
            ("DELETE", self.delete.as_deref()),
            ("HEAD", self.head.as_deref()),
        ];

        let mut found: Option<(&'static str, &str)> = None;
        let mut count = 0usize;
        for (method, value) in candidates {
            if let Some(path) = value {
                found = Some((method, path));
                count += 1;
            }
        }

        match (count, found) {
            (1, Some(pair)) => Ok(pair),
            (0, _) => Err(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "step must define exactly one HTTP method (get, post, put, patch, delete, or head)".to_string(),
            }),
            _ => Err(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "step must define only one HTTP method (found multiple)".to_string(),
            }),
        }
    }
}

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
