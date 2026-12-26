//! Step accessors, request rendering, and HTTP step execution.

use std::collections::BTreeMap;

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use serde_json::Value;

use crate::feeders::template::{CompiledTemplate, TemplateContext};
use crate::safety::SsrfPolicy;
use crate::transport::{
    RequestBody, TransportError, TransportPool, TransportRequest, TransportResponse, VuCookieJar,
    execute_with_redirects,
};

use super::super::types::{
    CompiledStep, CompiledStepKind, GraphQlSubscription, LifecycleError, WsFramePayload,
};

impl CompiledStep {
    /// Base URL this step dials, given the spec-level target.
    #[must_use]
    pub fn target_base<'a>(&'a self, default_target: &'a str) -> &'a str {
        self.target.as_deref().unwrap_or(default_target)
    }

    /// LLM decoding recipe of this step, if it is an LLM request.
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn llm_spec(&self) -> Option<&crate::protocols::llm::LlmStreamSpec> {
        match &self.kind {
            CompiledStepKind::Sse { llm, .. } => llm.as_ref(),
            _ => None,
        }
    }

    /// `sse.agentic_loop` limits of this step, if it runs a multi-turn agent task.
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn agentic_limits(
        &self,
    ) -> Option<&crate::protocols::llm_conversation::ConversationLimits> {
        match &self.kind {
            CompiledStepKind::Sse { agentic, .. } => agentic.as_ref(),
            _ => None,
        }
    }

    /// Compiled `sse.agentic_loop.tool_handlers` of this step, if any.
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn tool_handlers(&self) -> Option<&crate::engine::tool_dispatch::CompiledToolHandlers> {
        match &self.kind {
            CompiledStepKind::Sse { tool_handlers, .. } => tool_handlers.as_deref(),
            _ => None,
        }
    }

    /// `sse.llm` request preset of this step, if any (renders a provider body per iteration).
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn llm_request(&self) -> Option<&crate::feeders::llm_prompt::CompiledLlmPrompt> {
        match &self.kind {
            CompiledStepKind::Sse { llm_request, .. } => llm_request.as_deref(),
            _ => None,
        }
    }

    /// Mutable LLM decoding recipe (used to attach the pre-flight cost rule, #120).
    #[cfg(feature = "llm")]
    pub fn llm_spec_mut(&mut self) -> Option<&mut crate::protocols::llm::LlmStreamSpec> {
        match &mut self.kind {
            CompiledStepKind::Sse { llm, .. } => llm.as_mut(),
            _ => None,
        }
    }

    /// Canonical method tag for traces and error records (`"GET"`, `"GRPC"`, `"WS"`, etc.).
    #[must_use]
    pub fn method_str(&self) -> &str {
        match &self.kind {
            CompiledStepKind::Http { method, .. } => method.as_str(),
            CompiledStepKind::Grpc { .. } => "GRPC",
            CompiledStepKind::Ws { .. } => "WS",
            CompiledStepKind::Sse { method, .. } => method.as_str(),
        }
    }

    /// Raw target path or gRPC method identifier for preview URLs and diagnostics.
    #[must_use]
    pub fn raw_target_path(&self) -> &str {
        match &self.kind {
            CompiledStepKind::Http { raw_path, .. } => raw_path,
            CompiledStepKind::Grpc { method, .. } => method,
            CompiledStepKind::Ws { raw_path, .. } => raw_path,
            CompiledStepKind::Sse { raw_path, .. } => raw_path,
        }
    }

    /// Render an HTTP step into a [`TransportRequest`] using `target_base` and `ctx`.
    pub fn render_request(
        &self,
        target_base: &str,
        ctx: &TemplateContext,
    ) -> Result<(TransportRequest, String), LifecycleError> {
        let CompiledStepKind::Http {
            method,
            path_template,
            headers: compiled_headers,
            body_template,
            is_json_body,
            ..
        } = &self.kind
        else {
            return Err(LifecycleError::InvalidMethod {
                method: self.method_str().to_string(),
                detail: "render_request is only supported for HTTP/HTTP3 steps".to_string(),
            });
        };

        let rendered_path =
            path_template
                .render(|k| ctx.get(k))
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/path", self.label),
                    source,
                })?;
        let full_url = join_target_and_path(target_base, &rendered_path);
        let uri: Uri = full_url.parse().map_err(|e: http::uri::InvalidUri| {
            let r = crate::safety::Redactor::new();
            LifecycleError::InvalidUri {
                uri: r.scrub_url(&full_url),
                detail: r.scrub_str(&e.to_string()),
            }
        })?;

        let headers = render_header_map(&self.label, compiled_headers, ctx)?;

        let mut headers = headers;
        let body = if let Some(body_tmpl) = body_template {
            let rendered_body =
                body_tmpl
                    .render(|k| ctx.get(k))
                    .map_err(|source| LifecycleError::Template {
                        field: format!("{}/body", self.label),
                        source,
                    })?;
            if *is_json_body && !headers.contains_key(http::header::CONTENT_TYPE) {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            RequestBody::Bytes(Bytes::from(rendered_body))
        } else {
            RequestBody::Empty
        };

        Ok((
            TransportRequest {
                method: method.clone(),
                uri,
                headers,
                body,
            },
            full_url,
        ))
    }

    /// Render a gRPC step's metadata headers and JSON request payload using `ctx`.
    ///
    /// Client/bidi streaming steps render a JSON array with one element per outbound message;
    /// `rows` supplies the `stream_feeder` rows.
    #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
    pub fn render_grpc_request(
        &self,
        ctx: &TemplateContext,
        rows: &[BTreeMap<String, String>],
    ) -> Result<(HeaderMap, Value), LifecycleError> {
        let CompiledStepKind::Grpc {
            metadata,
            payload_template,
            mode,
            message_templates,
            stream_feeder,
            ..
        } = &self.kind
        else {
            return Err(LifecycleError::InvalidMethod {
                method: self.method_str().to_string(),
                detail: "render_grpc_request is only supported for gRPC steps".to_string(),
            });
        };

        let hdrs = render_header_map(&self.label, metadata, ctx)?;
        let render = |tmpl: &CompiledTemplate, ctx: &TemplateContext, field: &str| {
            render_json_template(tmpl, ctx, format!("{}/grpc/{field}", self.label))
        };
        let payload = if mode.streams_requests() {
            let mut messages = Vec::with_capacity(message_templates.len() + rows.len());
            for tmpl in message_templates {
                messages.push(render(tmpl, ctx, "messages")?);
            }
            if let (Some(feeder), Some(tmpl)) = (stream_feeder, payload_template) {
                let mut row_ctx = ctx.clone();
                for row in rows {
                    row_ctx.insert_feeder_row(feeder, row);
                    messages.push(render(tmpl, &row_ctx, "json")?);
                }
            }
            Value::Array(messages)
        } else if let Some(tmpl) = payload_template {
            render(tmpl, ctx, "json")?
        } else {
            serde_json::json!({})
        };

        Ok((hdrs, payload))
    }

    /// Render a WebSocket step into `(uri, headers, frame_payload, full_url)` using `target_base` and `ctx`.
    pub fn render_ws_request(
        &self,
        target_base: &str,
        ctx: &TemplateContext,
    ) -> Result<(Uri, HeaderMap, WsFramePayload, String), LifecycleError> {
        let CompiledStepKind::Ws {
            path_template,
            headers: compiled_headers,
            send_text,
            send_binary_template,
            send_binary,
            graphql,
            ..
        } = &self.kind
        else {
            return Err(LifecycleError::InvalidMethod {
                method: self.method_str().to_string(),
                detail: "render_ws_request is only supported for WebSocket steps".to_string(),
            });
        };

        let rendered_path =
            path_template
                .render(|k| ctx.get(k))
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/ws/path", self.label),
                    source,
                })?;
        let full_url = join_target_and_path(target_base, &rendered_path);
        let uri: Uri = full_url.parse().map_err(|e: http::uri::InvalidUri| {
            let r = crate::safety::Redactor::new();
            LifecycleError::InvalidUri {
                uri: r.scrub_url(&full_url),
                detail: r.scrub_str(&e.to_string()),
            }
        })?;

        let headers = render_header_map(&self.label, compiled_headers, ctx)?;

        if let Some(graphql) = graphql {
            let mut headers = headers;
            headers.insert(
                http::header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static("graphql-transport-ws"),
            );
            let subscription = GraphQlSubscription {
                init: graphql
                    .init
                    .as_ref()
                    .map(|t| {
                        render_json_template(t, ctx, format!("{}/ws/connection_init", self.label))
                    })
                    .transpose()?,
                subscribe: render_json_template(
                    &graphql.subscribe,
                    ctx,
                    format!("{}/ws/graphql", self.label),
                )?,
                max_events: graphql.max_events,
            };
            let payload = WsFramePayload::GraphQl(Box::new(subscription));
            return Ok((uri, headers, payload, full_url));
        }

        let payload = if let Some(tmpl) = send_text {
            let text = tmpl
                .render(|k| ctx.get(k))
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/ws/send_text", self.label),
                    source,
                })?;
            WsFramePayload::Text(text)
        } else if let Some(tmpl) = send_binary_template {
            let rendered_b64 =
                tmpl.render(|k| ctx.get(k))
                    .map_err(|source| LifecycleError::Template {
                        field: format!("{}/ws/send_binary_base64", self.label),
                        source,
                    })?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&rendered_b64)
                .map_err(|e| LifecycleError::InvalidBase64 {
                    field: format!("{}/ws/send_binary_base64", self.label),
                    detail: e.to_string(),
                })?;
            WsFramePayload::Binary(Bytes::from(decoded))
        } else if let Some(bytes) = send_binary {
            WsFramePayload::Binary(bytes.clone())
        } else {
            WsFramePayload::Binary(Bytes::from_static(b"ping-frame"))
        };

        Ok((uri, headers, payload, full_url))
    }

    /// Render an SSE step into `(method, uri, headers, body, full_url)` using `target_base` and `ctx`.
    pub fn render_sse_request(
        &self,
        target_base: &str,
        ctx: &TemplateContext,
    ) -> Result<(Method, Uri, HeaderMap, Option<Bytes>, String), LifecycleError> {
        let CompiledStepKind::Sse {
            method,
            path_template,
            headers: compiled_headers,
            body_template,
            is_json_body,
            ..
        } = &self.kind
        else {
            return Err(LifecycleError::InvalidMethod {
                method: self.method_str().to_string(),
                detail: "render_sse_request is only supported for SSE steps".to_string(),
            });
        };

        let rendered_path =
            path_template
                .render(|k| ctx.get(k))
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/sse/path", self.label),
                    source,
                })?;
        let full_url = join_target_and_path(target_base, &rendered_path);
        let uri: Uri = full_url.parse().map_err(|e: http::uri::InvalidUri| {
            let r = crate::safety::Redactor::new();
            LifecycleError::InvalidUri {
                uri: r.scrub_url(&full_url),
                detail: r.scrub_str(&e.to_string()),
            }
        })?;

        let mut headers = render_header_map(&self.label, compiled_headers, ctx)?;
        #[cfg(feature = "llm")]
        if let Some(preset) = self.llm_request() {
            let rendered = preset
                .render(ctx)
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/sse/llm", self.label),
                    source,
                })?;
            if !headers.contains_key(http::header::CONTENT_TYPE) {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            return Ok((
                method.clone(),
                uri,
                headers,
                Some(rendered.body_bytes()),
                full_url,
            ));
        }
        let body = if let Some(body_tmpl) = body_template {
            let rendered_body =
                body_tmpl
                    .render(|k| ctx.get(k))
                    .map_err(|source| LifecycleError::Template {
                        field: format!("{}/sse/body", self.label),
                        source,
                    })?;
            if *is_json_body && !headers.contains_key(http::header::CONTENT_TYPE) {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            Some(Bytes::from(rendered_body))
        } else {
            None
        };

        Ok((method.clone(), uri, headers, body, full_url))
    }
}

fn render_json_template(
    tmpl: &CompiledTemplate,
    ctx: &TemplateContext,
    field: String,
) -> Result<Value, LifecycleError> {
    let rendered = tmpl
        .render(|k| ctx.get(k))
        .map_err(|source| LifecycleError::Template {
            field: field.clone(),
            source,
        })?;
    serde_json::from_str(&rendered).map_err(|e| LifecycleError::InvalidJsonPayload {
        field,
        detail: e.to_string(),
    })
}

fn render_header_map(
    step_label: &str,
    compiled_headers: &[(String, CompiledTemplate)],
    ctx: &TemplateContext,
) -> Result<HeaderMap, LifecycleError> {
    let mut headers = HeaderMap::new();
    for (name, tmpl) in compiled_headers {
        let val_str = tmpl
            .render(|k| ctx.get(k))
            .map_err(|source| LifecycleError::Template {
                field: format!("{step_label}/headers/{name}"),
                source,
            })?;
        let hdr_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|e| LifecycleError::InvalidHeader {
                name: name.clone(),
                detail: e.to_string(),
            })?;
        let hdr_val =
            HeaderValue::from_str(&val_str).map_err(|e| LifecycleError::InvalidHeader {
                name: name.clone(),
                detail: e.to_string(),
            })?;
        headers.insert(hdr_name, hdr_val);
    }
    Ok(headers)
}

/// Returns `true` if `path_or_url` begins with an absolute HTTP(S) or WebSocket scheme.
#[must_use]
pub(crate) fn is_full_url(path_or_url: &str) -> bool {
    ["http://", "https://", "ws://", "wss://"]
        .iter()
        .any(|prefix| {
            path_or_url
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        })
}

/// Join `target_base` (e.g. `http://127.0.0.1:8080`) with a rendered `path_or_url`.
#[must_use]
pub fn join_target_and_path(target_base: &str, path_or_url: &str) -> String {
    if is_full_url(path_or_url) {
        return path_or_url.to_string();
    }
    let base = target_base.trim_end_matches('/');
    if path_or_url.is_empty() {
        return base.to_string();
    }
    if path_or_url.starts_with('/') {
        format!("{base}{path_or_url}")
    } else {
        format!("{base}/{path_or_url}")
    }
}

/// Execute a single compiled HTTP step on `pool` (using `execute_with_redirects` when `ssrf_policy`
/// is present).
pub async fn execute_compiled_step(
    pool: &TransportPool,
    vu_id: u64,
    slot: usize,
    req: TransportRequest,
    cookies: Option<&VuCookieJar>,
    ssrf_policy: Option<&SsrfPolicy>,
) -> Result<TransportResponse, TransportError> {
    if let Some(policy) = ssrf_policy {
        execute_with_redirects(pool, vu_id, slot, req, cookies, policy).await
    } else {
        pool.execute(vu_id, slot, req, cookies).await
    }
}
