//! Semantic validation and SSRF URL extraction for `sse.agentic_loop.tool_handlers`.

use serde_json::Value;

use super::super::ConfigError;
use super::super::types::{
    AgenticLoopConfig, GrpcToolHandlerConfig, HttpToolHandlerConfig, MAX_TOOL_HANDLERS,
    MAX_TOOL_PAYLOAD_BYTES, McpToolHandlerConfig, MockToolHandlerConfig, TOOL_HANDLER_WILDCARD,
    ToolHandlerConfig, parse_duration,
};
use super::templates::{
    MAX_MCP_TOOL_NAME_LEN, MAX_TOOL_TIMEOUT_SECS, TOOL_HTTP_METHODS, ToolUrlTemplate,
    is_reserved_mcp_header, parse_static_grpc_target, valid_mcp_tool_name, validate_static_mcp_url,
};

fn valid_handler_name(name: &str) -> bool {
    name == TOOL_HANDLER_WILDCARD
        || (!name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

fn validate_timeout(raw: Option<&str>, path: &str) -> Result<(), ConfigError> {
    let Some(raw) = raw else { return Ok(()) };
    let d = parse_duration(raw, path)?;
    if d.is_zero() || d.as_secs() > MAX_TOOL_TIMEOUT_SECS {
        return Err(ConfigError::SemanticValidation {
            instance_path: path.to_string(),
            message: format!(
                "tool handler timeout must be greater than 0 and at most {MAX_TOOL_TIMEOUT_SECS}s"
            ),
        });
    }
    Ok(())
}

fn validate_headers<'a>(
    headers: impl Iterator<Item = (&'a String, &'a String)>,
    path: &str,
    field: &str,
) -> Result<(), ConfigError> {
    for (k, v) in headers {
        let name_ok = http::HeaderName::from_bytes(k.as_bytes()).is_ok();
        let value_ok = http::HeaderValue::from_str(v).is_ok();
        if !name_ok || !value_ok {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{path}/{field}/{k}"),
                message: format!("invalid tool handler {field} entry '{k}'"),
            });
        }
    }
    Ok(())
}

fn validate_mock(cfg: &MockToolHandlerConfig, path: &str) -> Result<(), ConfigError> {
    if let Some(raw) = cfg.latency.as_deref() {
        crate::engine::ThinkTime::parse(raw, &format!("{path}/latency"))?;
    }
    if let Some(result) = &cfg.result {
        let len = match result {
            Value::String(s) => s.len(),
            other => other.to_string().len(),
        };
        if len > MAX_TOOL_PAYLOAD_BYTES as usize {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{path}/result"),
                message: format!(
                    "mock tool result is {len} bytes; the limit is {MAX_TOOL_PAYLOAD_BYTES} (64 KiB)"
                ),
            });
        }
    }
    Ok(())
}

fn validate_http(cfg: &HttpToolHandlerConfig, path: &str) -> Result<(), ConfigError> {
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{path}{suffix}"),
        message,
    };
    let method = cfg.method.as_deref().unwrap_or("POST");
    if !TOOL_HTTP_METHODS.contains(&method) {
        return Err(err(
            "/method",
            format!(
                "tool handler http.method must be one of {}",
                TOOL_HTTP_METHODS.join(", ")
            ),
        ));
    }
    if method == "GET" && cfg.json.is_some() {
        return Err(err(
            "/json",
            "http.json is not allowed with method GET".to_string(),
        ));
    }
    // An unresolved `${ENV}` (deferred validation) is checked once the environment is known.
    if !cfg.url.contains("${") {
        ToolUrlTemplate::compile(&cfg.url).map_err(|m| err("/url", m))?;
    }
    validate_headers(cfg.headers.iter(), path, "headers")?;
    validate_timeout(cfg.timeout.as_deref(), &format!("{path}/timeout"))
}

fn validate_grpc(cfg: &GrpcToolHandlerConfig, path: &str) -> Result<(), ConfigError> {
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{path}{suffix}"),
        message,
    };
    if !cfg.target.contains("${") {
        parse_static_grpc_target(&cfg.target).map_err(|m| err("/target", m))?;
    }
    let method = cfg.method.trim_start_matches('/');
    let valid = method
        .split_once('/')
        .is_some_and(|(svc, m)| !svc.is_empty() && !m.is_empty() && !m.contains('/'));
    if !valid {
        return Err(err(
            "/method",
            format!(
                "gRPC tool method '{}' must be 'package.Service/Method'",
                cfg.method
            ),
        ));
    }
    validate_headers(cfg.metadata.iter(), path, "metadata")?;
    validate_timeout(cfg.timeout.as_deref(), &format!("{path}/timeout"))
}

fn validate_mcp(cfg: &McpToolHandlerConfig, path: &str) -> Result<(), ConfigError> {
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{path}{suffix}"),
        message,
    };
    // An unresolved `${ENV}` (deferred validation) is checked once the environment is known.
    if !cfg.url.contains("${") {
        validate_static_mcp_url(&cfg.url).map_err(|m| err("/url", m))?;
    }
    if let Some(tool) = cfg.tool.as_deref()
        && !valid_mcp_tool_name(tool)
    {
        return Err(err(
            "/tool",
            format!(
                "MCP tool name '{tool}' must match ^[A-Za-z0-9_.-]{{1,{MAX_MCP_TOOL_NAME_LEN}}}$"
            ),
        ));
    }
    if let Some(name) = cfg.headers.keys().find(|k| is_reserved_mcp_header(k)) {
        return Err(err(
            &format!("/headers/{name}"),
            format!("header '{name}' is set by the MCP client and cannot be overridden"),
        ));
    }
    if let Some(json) = &cfg.json
        && !json.is_object()
    {
        return Err(err(
            "/json",
            "mcp.json must be a JSON object (MCP tool arguments are an object)".to_string(),
        ));
    }
    validate_headers(cfg.headers.iter(), path, "headers")?;
    validate_timeout(cfg.timeout.as_deref(), &format!("{path}/timeout"))
}

/// Validate `sse.agentic_loop.tool_handlers` (`base` is the `.../agentic_loop` pointer).
pub(crate) fn validate_tool_handlers(
    cfg: &AgenticLoopConfig,
    base: &str,
) -> Result<(), ConfigError> {
    if cfg.tool_handlers.len() > MAX_TOOL_HANDLERS {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{base}/tool_handlers"),
            message: format!("at most {MAX_TOOL_HANDLERS} tool_handlers entries are allowed"),
        });
    }
    for (name, handler) in &cfg.tool_handlers {
        let path = format!(
            "{base}/tool_handlers/{}",
            crate::util::text::escape_json_pointer(name)
        );
        validate_tool_handler(name, handler, &path)?;
    }
    Ok(())
}

fn validate_tool_handler(
    name: &str,
    handler: &ToolHandlerConfig,
    path: &str,
) -> Result<(), ConfigError> {
    if !valid_handler_name(name) {
        return Err(ConfigError::SemanticValidation {
            instance_path: path.to_string(),
            message: format!(
                "tool handler name '{name}' must match ^[A-Za-z0-9_-]{{1,64}}$ or be '{TOOL_HANDLER_WILDCARD}'"
            ),
        });
    }
    if handler.stdio.is_some() {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{path}/stdio"),
            message: "stdio tool handlers are forbidden: loadbench never spawns tool processes; use mock, http, grpc or mcp (Streamable HTTP)".to_string(),
        });
    }
    if handler.kind().is_none() {
        return Err(ConfigError::SemanticValidation {
            instance_path: path.to_string(),
            message: format!(
                "tool handler '{name}' must set exactly one of mock, http, grpc or mcp"
            ),
        });
    }
    if let Some(mock) = &handler.mock {
        validate_mock(mock, &format!("{path}/mock"))?;
    }
    if let Some(http) = &handler.http {
        validate_http(http, &format!("{path}/http"))?;
    }
    if let Some(grpc) = &handler.grpc {
        validate_grpc(grpc, &format!("{path}/grpc"))?;
    }
    if let Some(mcp) = &handler.mcp {
        validate_mcp(mcp, &format!("{path}/mcp"))?;
    }
    Ok(())
}

/// Every static tool URL / gRPC target of `cfg` as `(instance_path, url)` (for SSRF checks).
pub(crate) fn tool_handler_urls<'a>(
    cfg: &'a AgenticLoopConfig,
    base: &str,
) -> Vec<(String, &'a str)> {
    let mut out = Vec::new();
    for (name, handler) in &cfg.tool_handlers {
        let path = format!(
            "{base}/tool_handlers/{}",
            crate::util::text::escape_json_pointer(name)
        );
        if let Some(http) = &handler.http {
            out.push((format!("{path}/http/url"), http.url.as_str()));
        }
        if let Some(grpc) = &handler.grpc {
            out.push((format!("{path}/grpc/target"), grpc.target.as_str()));
        }
        if let Some(mcp) = &handler.mcp {
            out.push((format!("{path}/mcp/url"), mcp.url.as_str()));
        }
    }
    out
}
