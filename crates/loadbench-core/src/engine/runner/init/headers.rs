//! Sensitive header, metadata, and JSON auth taint registration helpers for runner initialization.

use serde_json::Value;

use crate::config::{Spec, StepConfig};
use crate::safety::{Redactor, is_sensitive_field_name, is_sensitive_header_name};

/// Replace string leaves containing `{{` with `Null` so static pre-run `redactor` tainting
/// skips runtime template placeholders while still registering literal sibling secrets.
fn strip_template_leaves(value: &Value) -> Value {
    match value {
        Value::String(s) if s.contains("{{") => Value::Null,
        Value::Array(items) => Value::Array(items.iter().map(strip_template_leaves).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), strip_template_leaves(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

pub(in crate::engine::runner) fn register_step_sensitive_headers(
    step: &StepConfig,
    redactor: &Redactor,
) {
    for (k, v) in &step.headers {
        if (is_sensitive_header_name(k) || is_sensitive_field_name(k)) && !v.contains("{{") {
            redactor.add_header_secret(v);
        }
    }
    if let Some(grpc) = &step.grpc {
        for (k, v) in &grpc.metadata {
            if (is_sensitive_header_name(k) || is_sensitive_field_name(k)) && !v.contains("{{") {
                redactor.add_header_secret(v);
            }
        }
    }
    if let Some(ws) = &step.ws {
        if let Some(init) = &ws.connection_init {
            let static_only = strip_template_leaves(init);
            redactor.taint_and_scrub_auth_json(&static_only);
        }
        for (k, v) in &ws.headers {
            if (is_sensitive_header_name(k) || is_sensitive_field_name(k)) && !v.contains("{{") {
                redactor.add_header_secret(v);
            }
        }
    }
    if let Some(sse) = &step.sse {
        for (k, v) in &sse.headers {
            if (is_sensitive_header_name(k) || is_sensitive_field_name(k)) && !v.contains("{{") {
                redactor.add_header_secret(v);
            }
        }
        // Review round 2, finding 3: credentials of `agentic_loop` tool servers. A tool server
        // that echoes its credential puts it into the tool result, the conversation, the next
        // LLM request body and the error ring.
        if let Some(agentic) = &sse.agentic_loop {
            for handler in agentic.tool_handlers.values() {
                let http = handler.http.iter().flat_map(|h| &h.headers);
                let grpc = handler.grpc.iter().flat_map(|g| &g.metadata);
                let mcp = handler.mcp.iter().flat_map(|m| &m.headers);
                for (k, v) in http.chain(grpc).chain(mcp) {
                    if (is_sensitive_header_name(k) || is_sensitive_field_name(k))
                        && !v.contains("{{")
                    {
                        redactor.add_header_secret(v);
                    }
                }
            }
        }
    }
}

pub(in crate::engine::runner) fn register_spec_sensitive_headers(spec: &Spec, redactor: &Redactor) {
    for step in &spec.setup {
        register_step_sensitive_headers(step, redactor);
    }
    for step in &spec.teardown {
        register_step_sensitive_headers(step, redactor);
    }
    if let Some(step) = spec.auth.as_ref().and_then(|a| a.step.as_ref()) {
        register_step_sensitive_headers(step, redactor);
    }
    for sc in &spec.scenarios {
        for step in &sc.steps {
            register_step_sensitive_headers(step, redactor);
        }
    }
}
