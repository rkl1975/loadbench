//! HTTP `agentic_loop` tool handler over the SSRF-pinned [`ProtocolConnector`].

use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Method, Uri};
use serde_json::Value;

use super::super::agentic::ToolOutput;
use super::dispatch::{error_output, header_map, parse_arguments, timeout_of};
use crate::config::tool_handlers::{ToolJsonTemplate, ToolTemplateError, ToolUrlTemplate};
use crate::config::{ConfigError, HttpToolHandlerConfig, MAX_TOOL_PAYLOAD_BYTES};
use crate::protocols::ProtocolConnector;
use crate::util::text::truncate_string_in_place;

#[derive(Debug)]
enum HttpBody {
    None,
    Arguments,
    Template(ToolJsonTemplate),
}

#[derive(Debug)]
pub(super) struct HttpHandler {
    method: Method,
    url: ToolUrlTemplate,
    headers: HeaderMap,
    body: HttpBody,
    timeout: Option<Duration>,
}

impl HttpHandler {
    pub(super) fn compile(cfg: &HttpToolHandlerConfig, path: &str) -> Result<Self, ConfigError> {
        let invalid = |suffix: &str, message: String| ConfigError::SemanticValidation {
            instance_path: format!("{path}{suffix}"),
            message,
        };
        let method_str = cfg.method.as_deref().unwrap_or("POST");
        let method = Method::from_bytes(method_str.as_bytes())
            .map_err(|e| invalid("/method", e.to_string()))?;
        let url = ToolUrlTemplate::compile(&cfg.url).map_err(|m| invalid("/url", m))?;
        let body = match (&cfg.json, method_str) {
            (Some(tmpl), _) => HttpBody::Template(ToolJsonTemplate::compile(tmpl)),
            (None, "GET" | "DELETE") => HttpBody::None,
            (None, _) => HttpBody::Arguments,
        };
        Ok(Self {
            method,
            url,
            headers: header_map(&cfg.headers, &format!("{path}/headers"))?,
            body,
            timeout: timeout_of(cfg.timeout.as_deref(), &format!("{path}/timeout"))?,
        })
    }

    pub(super) async fn call(
        &self,
        connector: &ProtocolConnector,
        arguments: &str,
        max_result_bytes: usize,
        redactor: Option<&crate::safety::Redactor>,
    ) -> ToolOutput {
        let args = match parse_arguments(arguments) {
            Ok(a) => a,
            Err(e) => return error_output(e),
        };
        let url = match self.url.render(args.as_ref()) {
            Ok(u) => u,
            Err(e) => return error_output(e),
        };
        let uri: Uri = match url.parse() {
            Ok(u) => u,
            Err(e) => return error_output(format!("invalid tool URL: {e}")),
        };
        let body = match &self.body {
            HttpBody::None => None,
            HttpBody::Arguments => Some(match &args {
                Some(map) => Value::Object(map.clone()),
                None => match serde_json::from_str::<Value>(arguments) {
                    Ok(v) => v,
                    Err(e) => return error_output(e),
                },
            }),
            HttpBody::Template(t) => match t.render(args.as_ref()) {
                Ok(v) => Some(v),
                Err(e) => return error_output(e),
            },
        };
        let mut headers = self.headers.clone();
        let body = match body {
            Some(value) => {
                let text = value.to_string();
                if text.len() > MAX_TOOL_PAYLOAD_BYTES as usize {
                    return error_output(ToolTemplateError::TooLarge {
                        what: "request body",
                        limit: MAX_TOOL_PAYLOAD_BYTES as usize,
                    });
                }
                headers
                    .entry(CONTENT_TYPE)
                    .or_insert(HeaderValue::from_static("application/json"));
                Some(Bytes::from(text))
            }
            None => None,
        };
        headers
            .entry(ACCEPT)
            .or_insert(HeaderValue::from_static("application/json"));
        let read_cap = redactor.map_or(max_result_bytes, |r| {
            max_result_bytes
                .max(MAX_TOOL_PAYLOAD_BYTES as usize)
                .saturating_add(r.max_variant_bytes().min(64 * 1024))
        });
        match connector
            .request_capped(
                self.method.clone(),
                &uri,
                headers,
                body,
                read_cap,
                self.timeout,
            )
            .await
        {
            Ok(resp) => {
                let raw = String::from_utf8_lossy(&resp.body);
                let mut content = match redactor {
                    Some(r) if resp.truncated => r.scrub_truncated_str(&raw),
                    Some(r) => r.scrub_str(&raw),
                    None => raw.into_owned(),
                };
                truncate_string_in_place(&mut content, max_result_bytes);
                ToolOutput {
                    content,
                    is_error: !resp.status.is_success(),
                }
            }
            Err(e) => error_output(format!("http tool call failed: {e}")),
        }
    }
}
