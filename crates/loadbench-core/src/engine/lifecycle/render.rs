//! Step accessors, request rendering, response check evaluation, extraction, and execution.

use std::collections::BTreeMap;

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use serde_json::Value;

use crate::config::checks::{CheckFailure, evaluate_graphql_no_errors, evaluate_message_bounds};
use crate::feeders::template::{CompiledTemplate, TemplateContext};
use crate::safety::SsrfPolicy;
use crate::transport::{
    RequestBody, TransportError, TransportPool, TransportRequest, TransportResponse, VuCookieJar,
    execute_with_redirects,
};

use super::types::{
    CompiledCheck, CompiledExtractSource, CompiledExtractor, CompiledStep, CompiledStepKind,
    GraphQlSubscription, LifecycleError, WsFramePayload,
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
        let uri: Uri = full_url.parse().map_err(|e| LifecycleError::InvalidUri {
            uri: full_url.clone(),
            detail: format!("{e}"),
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
        let uri: Uri = full_url.parse().map_err(|e| LifecycleError::InvalidUri {
            uri: full_url.clone(),
            detail: format!("{e}"),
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
        let uri: Uri = full_url.parse().map_err(|e| LifecycleError::InvalidUri {
            uri: full_url.clone(),
            detail: format!("{e}"),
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

/// Evaluate pre-compiled checks against an HTTP status code and optional parsed JSON body.
pub fn evaluate_compiled_checks(
    checks: &[CompiledCheck],
    status: u16,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_with_protocol(checks, Some(status), None, json_body)
}

/// Evaluate pre-compiled checks against a gRPC status code and optional parsed JSON body.
pub fn evaluate_compiled_grpc_checks(
    checks: &[CompiledCheck],
    grpc_status: i32,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_with_protocol(checks, None, Some(grpc_status), json_body)
}

/// Evaluate pre-compiled checks against a WebSocket step; `events_total` is set for subscriptions.
pub fn evaluate_compiled_ws_checks(
    checks: &[CompiledCheck],
    events_total: Option<usize>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(checks, None, None, events_total, json_body, None)
}

/// Evaluate pre-compiled checks against a `graphql-transport-ws` subscription outcome.
///
/// Fails `graphql_no_errors: true` whenever `errored` is true even if `json_body` (`events`)
/// contains only `next` payloads or hit its retention cap.
pub fn evaluate_compiled_ws_subscription_checks(
    checks: &[CompiledCheck],
    events_total: usize,
    errored: bool,
    error_payload: Option<&Value>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    let err_count = errored.then(|| {
        error_payload
            .and_then(|p| p.as_array().map(Vec::len))
            .unwrap_or(1)
            .max(1)
    });
    evaluate_compiled_checks_inner(checks, None, None, Some(events_total), json_body, err_count)
}

/// Evaluate pre-compiled checks against a streaming gRPC outcome.
pub fn evaluate_compiled_grpc_stream_checks(
    checks: &[CompiledCheck],
    grpc_status: i32,
    messages_total: usize,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    for chk in checks {
        evaluate_message_bounds(chk.min_messages, chk.max_messages, Some(messages_total))?;
    }
    evaluate_compiled_grpc_checks(checks, grpc_status, json_body)
}

/// Evaluate pre-compiled checks against an SSE HTTP status code, event count, and optional parsed JSON body.
pub fn evaluate_compiled_sse_checks(
    checks: &[CompiledCheck],
    status: u16,
    events_total: usize,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(
        checks,
        Some(status),
        None,
        Some(events_total),
        json_body,
        None,
    )
}

/// Evaluate pre-compiled checks against HTTP/gRPC status codes and an optional parsed JSON body.
pub fn evaluate_compiled_checks_with_protocol(
    checks: &[CompiledCheck],
    http_status: Option<u16>,
    grpc_status: Option<i32>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(checks, http_status, grpc_status, None, json_body, None)
}

fn evaluate_compiled_checks_inner(
    checks: &[CompiledCheck],
    http_status: Option<u16>,
    grpc_status: Option<i32>,
    events_total: Option<usize>,
    json_body: Option<&Value>,
    graphql_err_count: Option<usize>,
) -> Result<(), CheckFailure> {
    for chk in checks {
        if let Some(expected) = chk.status {
            match http_status {
                Some(actual) if actual == expected => {}
                Some(actual) => {
                    return Err(CheckFailure::StatusMismatch { expected, actual });
                }
                None => return Err(CheckFailure::MissingStatus),
            }
        }
        if let Some(expected_grpc) = chk.grpc_status {
            match grpc_status {
                Some(actual) if actual == i32::from(expected_grpc) => {}
                Some(actual) => {
                    return Err(CheckFailure::GrpcStatusMismatch {
                        expected: expected_grpc,
                        actual,
                    });
                }
                None => return Err(CheckFailure::MissingGrpcStatus),
            }
        }
        if chk.min_events.is_some() || chk.max_events.is_some() {
            let actual = events_total.ok_or(CheckFailure::MissingEventCount)?;
            if let Some(min) = chk.min_events
                && actual < min
            {
                return Err(CheckFailure::TooFewEvents { min, actual });
            }
            if let Some(max) = chk.max_events
                && actual > max
            {
                return Err(CheckFailure::TooManyEvents { max, actual });
            }
        }
        if chk.graphql_no_errors {
            if let Some(count) = graphql_err_count {
                return Err(CheckFailure::GraphQlErrors { count });
            }
            evaluate_graphql_no_errors(json_body)?;
        }
        if let Some(jp) = &chk.jsonpath {
            let body = json_body.ok_or_else(|| CheckFailure::MissingJsonBody {
                expr: jp.expr.clone(),
            })?;
            jp.evaluate(body)?;
        }
    }
    Ok(())
}

/// Extract variables from a response, returning `(name, value, is_secret)` triples.
pub fn extract_from_response(
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Result<Vec<(String, String, bool)>, LifecycleError> {
    let (out, first_err) = extract_from_response_partial(step_label, extracts, json_body, headers);
    match first_err {
        Some(err) => Err(err),
        None => Ok(out),
    }
}

/// Extract variables from a JSON body and response headers/metadata, collecting all matched
/// `(name, value, is_secret)` entries along with the first [`LifecycleError`] if any extractor
/// failed.
///
/// Collecting partial matches allows callers to taint `secret: true` variables into
/// `EphemeralTaintGuard` even when another extractor on the same step fails.
pub fn extract_from_response_partial(
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> (Vec<(String, String, bool)>, Option<LifecycleError>) {
    let mut out = Vec::with_capacity(extracts.len());
    let mut first_err: Option<LifecycleError> = None;
    for ext in extracts {
        match extract_one(ext, json_body, headers) {
            Ok(value) => out.push((ext.name.clone(), value, ext.secret)),
            Err(reason) => {
                first_err.get_or_insert_with(|| LifecycleError::Extract {
                    step: step_label.to_string(),
                    var: ext.name.clone(),
                    reason,
                });
            }
        }
    }
    (out, first_err)
}

fn extract_one(
    ext: &CompiledExtractor,
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Result<String, String> {
    match &ext.source {
        CompiledExtractSource::JsonPath { expr, path } => {
            let body = json_body.ok_or_else(|| "response body is not valid JSON".to_string())?;
            let nodes = path.query(body);
            match nodes.first() {
                None => Err(format!("jsonpath '{expr}' matched 0 nodes")),
                Some(Value::Null) => Err(format!("jsonpath '{expr}' matched null")),
                Some(Value::String(s)) => Ok(s.clone()),
                Some(Value::Number(n)) => Ok(n.to_string()),
                Some(Value::Bool(b)) => Ok(b.to_string()),
                Some(other) => Ok(serde_json::to_string(other).unwrap_or_default()),
            }
        }
        CompiledExtractSource::Header(name) => headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("response header/metadata '{name}' is missing")),
    }
}

/// Convert a response [`HeaderMap`] into `(name, value)` pairs.
pub(crate) fn header_map_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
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
