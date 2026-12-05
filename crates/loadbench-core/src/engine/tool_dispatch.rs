//! `agentic_loop` tool dispatch (M6 #118, `llm` feature).
//!
//! [`CompiledToolHandlers`] is compiled once per step from `sse.agentic_loop.tool_handlers` and
//! shared by every VU. For each agent task the runner wraps it in a [`ToolDispatcher`], the
//! [`ToolExecutor`] the loop calls for every tool call the model requests:
//!
//! - **`mock`** — sleeps for a latency sampled from a per-VU `StdRng` seeded with
//!   `seed` and the VU id (same `think_time` distribution syntax), then returns a static JSON
//!   result. No network I/O.
//! - **`http`** — renders the static-origin URL template (arguments percent-encoded with
//!   `NON_ALPHANUMERIC`) and the optional JSON body template, then sends the request through the
//!   run's SSRF-pinned [`ProtocolConnector`] (same `EffectivePolicy`, DNS pinning, `max_rps` and
//!   `max_in_flight` as every other dial). The response body is read up to
//!   `max_tool_result_bytes` (<= 64 KiB).
//! - **`grpc`** — a unary call through [`DynamicGrpcClient`] over the same connector, with
//!   descriptors from the spec-level `grpc` block (`proto_files` / `descriptor_set` /
//!   `reflection`, maintainer decision D9).
//! - **`mcp`** — a JSON-RPC 2.0 `tools/call` on a static MCP Streamable-HTTP endpoint through the
//!   pure-Rust [`McpClient`] (M6 #179) over the same connector; the `initialize` session is
//!   shared by every VU of the handler and the flattened result is cut to
//!   `max_tool_result_bytes` (<= 64 KiB) before it is appended to the conversation.
//!
//! Failures never abort the task: they are returned to the model as tool errors
//! (`is_error: true`) with a short JSON message, exactly like a real agent framework would.
//! Nothing here ever spawns a process (`stdio` handlers are rejected at validation).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use prost_reflect::DescriptorPool;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::{Map, Value, json};

use super::agentic::{ToolExecutor, ToolFuture, ToolInvocation, ToolOutput};
use super::runner::ThinkTime;
use crate::config::tool_handlers::{
    ToolJsonTemplate, ToolTemplateError, ToolUrlTemplate, parse_static_grpc_target,
};
use crate::config::{
    AgenticLoopConfig, ConfigError, GrpcToolHandlerConfig, HttpToolHandlerConfig,
    MAX_TOOL_PAYLOAD_BYTES, McpToolHandlerConfig, MockToolHandlerConfig, TOOL_HANDLER_WILDCARD,
    ToolHandlerConfig, parse_duration,
};
use crate::protocols::mcp_client::McpClient;
use crate::protocols::{
    DynamicGrpcClient, ProtocolConnector, ProtocolError, resolve_method_in_pool,
};

/// `splitmix64` finaliser used to derive per-VU seeds.
const fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Seed of the latency `StdRng` of VU `vu_id` for a mock handler seeded with `seed`.
#[must_use]
pub const fn mock_vu_seed(seed: u64, vu_id: u64) -> u64 {
    splitmix64(seed ^ splitmix64(vu_id.wrapping_add(1)))
}

fn error_output(message: impl std::fmt::Display) -> ToolOutput {
    ToolOutput {
        content: json!({ "error": message.to_string() }).to_string(),
        is_error: true,
    }
}

/// `Err` when `payload` serializes to more than [`MAX_TOOL_PAYLOAD_BYTES`] (review round 2: the
/// gRPC / MCP request payload gets the same cap as the HTTP body). Serialization stops as soon
/// as the cap is crossed, so an oversized payload is never fully materialized as text.
fn check_payload_size(payload: &Value) -> Result<(), ToolOutput> {
    struct Counter {
        written: usize,
        limit: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written = self.written.saturating_add(buf.len());
            if self.written > self.limit {
                return Err(std::io::Error::other("tool payload too large"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let limit = MAX_TOOL_PAYLOAD_BYTES as usize;
    let mut counter = Counter { written: 0, limit };
    if serde_json::to_writer(&mut counter, payload).is_err() || counter.written > limit {
        return Err(error_output(ToolTemplateError::TooLarge {
            what: "request body",
            limit,
        }));
    }
    Ok(())
}

fn result_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Parse tool-call argument text (empty means `{}`); `None` when it is not a JSON object.
fn parse_arguments(raw: &str) -> Result<Option<Map<String, Value>>, String> {
    if raw.trim().is_empty() {
        return Ok(Some(Map::new()));
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => Ok(Some(map)),
        Ok(_) => Ok(None),
        Err(e) => Err(format!("tool arguments are not valid JSON: {e}")),
    }
}

fn header_map(entries: &BTreeMap<String, String>, path: &str) -> Result<HeaderMap, ConfigError> {
    let mut out = HeaderMap::with_capacity(entries.len());
    for (k, v) in entries {
        let name = HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes());
        let value = HeaderValue::from_str(v);
        match (name, value) {
            (Ok(name), Ok(value)) => {
                out.append(name, value);
            }
            _ => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{path}/{k}"),
                    message: format!("invalid tool handler header '{k}'"),
                });
            }
        }
    }
    Ok(out)
}

fn timeout_of(raw: Option<&str>, path: &str) -> Result<Option<Duration>, ConfigError> {
    raw.map(|r| parse_duration(r, path)).transpose()
}

#[derive(Debug)]
struct MockHandler {
    latency: Option<ThinkTime>,
    content: String,
    is_error: bool,
    seed: u64,
    /// One latency RNG per VU, so each VU's sample sequence is deterministic for a seed.
    rngs: Mutex<HashMap<u64, StdRng>>,
}

impl MockHandler {
    fn compile(name: &str, cfg: &MockToolHandlerConfig, path: &str) -> Result<Self, ConfigError> {
        let latency = cfg
            .latency
            .as_deref()
            .map(|raw| ThinkTime::parse(raw, &format!("{path}/latency")))
            .transpose()?;
        let content = cfg.result.as_ref().map_or_else(
            || json!({ "tool": name, "status": "ok" }).to_string(),
            result_text,
        );
        Ok(Self {
            latency,
            content,
            is_error: cfg.is_error,
            seed: cfg.seed.unwrap_or(0),
            rngs: Mutex::new(HashMap::new()),
        })
    }

    /// Next latency sample of `vu_id`'s seeded `StdRng`.
    fn sample_latency(&self, vu_id: u64) -> Duration {
        let Some(latency) = &self.latency else {
            return Duration::ZERO;
        };
        if let ThinkTime::Fixed(d) = latency {
            return *d;
        }
        let mut rngs = self.rngs.lock().unwrap_or_else(|p| p.into_inner());
        let rng = rngs
            .entry(vu_id)
            .or_insert_with(|| StdRng::seed_from_u64(mock_vu_seed(self.seed, vu_id)));
        latency.sample(rng)
    }

    async fn call(&self, vu_id: u64) -> ToolOutput {
        let delay = self.sample_latency(vu_id);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        ToolOutput {
            content: self.content.clone(),
            is_error: self.is_error,
        }
    }
}

#[derive(Debug)]
enum HttpBody {
    None,
    Arguments,
    Template(ToolJsonTemplate),
}

#[derive(Debug)]
struct HttpHandler {
    method: Method,
    url: ToolUrlTemplate,
    headers: HeaderMap,
    body: HttpBody,
    timeout: Option<Duration>,
}

impl HttpHandler {
    fn compile(cfg: &HttpToolHandlerConfig, path: &str) -> Result<Self, ConfigError> {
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

    async fn call(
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
                crate::protocols::llm_conversation::truncate_on_char_boundary(
                    &mut content,
                    max_result_bytes,
                );
                ToolOutput {
                    content,
                    is_error: !resp.status.is_success(),
                }
            }
            Err(e) => error_output(format!("http tool call failed: {e}")),
        }
    }
}

struct GrpcHandler {
    target: Uri,
    method: String,
    metadata: HeaderMap,
    json: Option<ToolJsonTemplate>,
    timeout: Option<Duration>,
    /// Descriptors from the spec-level `grpc` block (`proto_files` / `descriptor_set`).
    pool: OnceLock<DescriptorPool>,
    /// Discover descriptors from the tool server via reflection when no pool is installed.
    reflection: AtomicBool,
    client: tokio::sync::Mutex<Option<DynamicGrpcClient>>,
}

impl std::fmt::Debug for GrpcHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcHandler")
            .field("target", &self.target)
            .field("method", &self.method)
            .field("timeout", &self.timeout)
            .field("reflection", &self.reflection)
            .finish_non_exhaustive()
    }
}

impl GrpcHandler {
    fn compile(cfg: &GrpcToolHandlerConfig, path: &str) -> Result<Self, ConfigError> {
        let target = parse_static_grpc_target(&cfg.target).map_err(|message| {
            ConfigError::SemanticValidation {
                instance_path: format!("{path}/target"),
                message,
            }
        })?;
        Ok(Self {
            target,
            method: cfg.method.trim_start_matches('/').to_string(),
            metadata: header_map(&cfg.metadata, &format!("{path}/metadata"))?,
            json: cfg.json.as_ref().map(ToolJsonTemplate::compile),
            timeout: timeout_of(cfg.timeout.as_deref(), &format!("{path}/timeout"))?,
            pool: OnceLock::new(),
            reflection: AtomicBool::new(false),
            client: tokio::sync::Mutex::new(None),
        })
    }

    fn check_unary(pool: &DescriptorPool, method: &str) -> Result<(), ProtocolError> {
        let desc = resolve_method_in_pool(pool, method)?;
        if desc.is_client_streaming() || desc.is_server_streaming() {
            return Err(ProtocolError::Proto(format!(
                "gRPC tool method '{method}' must be unary"
            )));
        }
        Ok(())
    }

    async fn client(
        &self,
        connector: &Arc<ProtocolConnector>,
        vu_id: u64,
    ) -> Result<DynamicGrpcClient, ProtocolError> {
        let mut guard = self.client.lock().await;
        if let Some(client) = guard.as_ref() {
            return Ok(client.clone());
        }
        let client = if let Some(pool) = self.pool.get() {
            DynamicGrpcClient::connect(Arc::clone(connector), &self.target, pool.clone(), vu_id)
                .await?
        } else if self.reflection.load(Ordering::Relaxed) {
            let client = DynamicGrpcClient::connect_with_reflection(
                Arc::clone(connector),
                &self.target,
                &[],
                vu_id,
            )
            .await?;
            Self::check_unary(client.descriptor_pool(), &self.method)?;
            client
        } else {
            return Err(ProtocolError::Proto(
                "gRPC tool descriptors are not loaded (set grpc.proto_files, grpc.descriptor_set or grpc.reflection)".to_string(),
            ));
        };
        *guard = Some(client.clone());
        Ok(client)
    }

    async fn call(
        &self,
        connector: &Arc<ProtocolConnector>,
        vu_id: u64,
        arguments: &str,
        max_result_bytes: usize,
        redactor: Option<&crate::safety::Redactor>,
    ) -> ToolOutput {
        let args = match parse_arguments(arguments) {
            Ok(a) => a,
            Err(e) => return error_output(e),
        };
        let payload = match &self.json {
            Some(t) => match t.render(args.as_ref()) {
                Ok(v) => v,
                Err(e) => return error_output(e),
            },
            None => match args {
                Some(map) => Value::Object(map),
                None => return error_output(ToolTemplateError::ArgumentsNotObject),
            },
        };
        if let Err(out) = check_payload_size(&payload) {
            return out;
        }
        let limit = self.timeout.unwrap_or_else(|| connector.timeouts().request);
        let call = async {
            let client = self.client(connector, vu_id).await?;
            client
                .unary_json_outcome(&self.method, &payload, Some(&self.metadata))
                .await
        };
        let outcome = match tokio::time::timeout(limit, call).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                // Reconnect on the next call (the channel may be broken).
                *self.client.lock().await = None;
                return error_output(format!("grpc tool call failed: {e}"));
            }
            Err(_) => {
                return error_output(format!(
                    "grpc tool call timed out after {}ms",
                    limit.as_millis()
                ));
            }
        };
        if outcome.status_code != 0 {
            let mut content = json!({
                "error": outcome.status_message,
                "grpc_status": outcome.status_code,
            })
            .to_string();
            if let Some(r) = redactor {
                content = r.scrub_str(&content);
            }
            return ToolOutput {
                content,
                is_error: true,
            };
        }
        let mut content = outcome
            .response_json
            .map_or_else(|| "{}".to_string(), |v| v.to_string());
        if let Some(r) = redactor {
            content = r.scrub_str(&content);
        }
        crate::protocols::llm_conversation::truncate_on_char_boundary(
            &mut content,
            max_result_bytes,
        );
        ToolOutput {
            content,
            is_error: false,
        }
    }
}

#[derive(Debug)]
struct McpHandler {
    /// MCP tool name; `None` calls the tool the model named.
    tool: Option<String>,
    json: Option<ToolJsonTemplate>,
    client: McpClient,
}

impl McpHandler {
    fn compile(cfg: &McpToolHandlerConfig, path: &str) -> Result<Self, ConfigError> {
        let invalid = |suffix: &str, message: String| ConfigError::SemanticValidation {
            instance_path: format!("{path}{suffix}"),
            message,
        };
        // Re-checked here because `${ENV}` URLs are only validated once resolved.
        crate::config::tool_handlers::validate_static_mcp_url(&cfg.url)
            .map_err(|m| invalid("/url", m))?;
        let client = McpClient::new(
            &cfg.url,
            header_map(&cfg.headers, &format!("{path}/headers"))?,
            timeout_of(cfg.timeout.as_deref(), &format!("{path}/timeout"))?,
        )
        .map_err(|e| invalid("/url", e.to_string()))?;
        Ok(Self {
            tool: cfg.tool.clone(),
            json: cfg.json.as_ref().map(ToolJsonTemplate::compile),
            client,
        })
    }

    async fn call(
        &self,
        connector: &ProtocolConnector,
        vu_id: u64,
        called: &str,
        arguments: &str,
        max_result_bytes: usize,
        redactor: Option<&crate::safety::Redactor>,
    ) -> ToolOutput {
        let args = match parse_arguments(arguments) {
            Ok(a) => a,
            Err(e) => return error_output(e),
        };
        let payload = match &self.json {
            Some(t) => match t.render(args.as_ref()) {
                Ok(v) => v,
                Err(e) => return error_output(e),
            },
            None => match args {
                Some(map) => Value::Object(map),
                None => return error_output(ToolTemplateError::ArgumentsNotObject),
            },
        };
        if let Err(out) = check_payload_size(&payload) {
            return out;
        }
        let name = self.tool.as_deref().unwrap_or(called);
        // A model-named tool (wildcard / no fixed `tool`) is forwarded to the MCP server only if
        // it is a well-formed MCP tool name; never echo arbitrary model output as the method.
        if self.tool.is_none() && !crate::config::tool_handlers::valid_mcp_tool_name(name) {
            return error_output(format!(
                "model-requested tool name is not a valid MCP tool name (^[A-Za-z0-9_.-]{{1,{}}}$)",
                crate::config::tool_handlers::MAX_MCP_TOOL_NAME_LEN
            ));
        }
        match self
            .client
            .call_tool_redacted(connector, vu_id, name, payload, max_result_bytes, redactor)
            .await
        {
            Ok(result) => ToolOutput {
                content: result.content,
                is_error: result.is_error,
            },
            Err(e) => error_output(format!("mcp tool call failed: {e}")),
        }
    }
}

#[derive(Debug)]
enum CompiledToolHandler {
    Mock(MockHandler),
    Http(HttpHandler),
    Grpc(GrpcHandler),
    Mcp(McpHandler),
}

/// Compiled `sse.agentic_loop.tool_handlers` of one step (shared by every VU).
#[derive(Debug)]
pub struct CompiledToolHandlers {
    handlers: BTreeMap<String, CompiledToolHandler>,
    max_result_bytes: usize,
}

impl CompiledToolHandlers {
    /// Compile the handlers of a validated `agentic_loop` block; `None` when it has none (the
    /// loop then answers with deterministic placeholders).
    pub fn compile(cfg: &AgenticLoopConfig, base: &str) -> Result<Option<Self>, ConfigError> {
        if cfg.tool_handlers.is_empty() {
            return Ok(None);
        }
        let mut handlers = BTreeMap::new();
        for (name, handler) in &cfg.tool_handlers {
            let path = format!("{base}/tool_handlers/{name}");
            handlers.insert(name.clone(), Self::compile_one(name, handler, &path)?);
        }
        Ok(Some(Self {
            handlers,
            max_result_bytes: cfg.tool_result_bytes() as usize,
        }))
    }

    fn compile_one(
        name: &str,
        cfg: &ToolHandlerConfig,
        path: &str,
    ) -> Result<CompiledToolHandler, ConfigError> {
        if cfg.stdio.is_some() {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{path}/stdio"),
                message: "stdio tool handlers are forbidden".to_string(),
            });
        }
        match (&cfg.mock, &cfg.http, &cfg.grpc, &cfg.mcp) {
            (Some(m), None, None, None) => Ok(CompiledToolHandler::Mock(MockHandler::compile(
                name,
                m,
                &format!("{path}/mock"),
            )?)),
            (None, Some(h), None, None) => Ok(CompiledToolHandler::Http(HttpHandler::compile(
                h,
                &format!("{path}/http"),
            )?)),
            (None, None, Some(g), None) => Ok(CompiledToolHandler::Grpc(GrpcHandler::compile(
                g,
                &format!("{path}/grpc"),
            )?)),
            (None, None, None, Some(m)) => Ok(CompiledToolHandler::Mcp(McpHandler::compile(
                m,
                &format!("{path}/mcp"),
            )?)),
            _ => Err(ConfigError::SemanticValidation {
                instance_path: path.to_string(),
                message: format!(
                    "tool handler '{name}' must set exactly one of mock, http, grpc or mcp"
                ),
            }),
        }
    }

    /// `true` when any handler is a gRPC tool.
    #[must_use]
    pub fn has_grpc(&self) -> bool {
        self.handlers
            .values()
            .any(|h| matches!(h, CompiledToolHandler::Grpc(_)))
    }

    /// Install the spec-level gRPC descriptors (`pool`) and/or enable server reflection for every
    /// gRPC tool, checking that each method exists and is unary when a pool is given.
    pub fn install_grpc_descriptors(
        &self,
        pool: Option<&DescriptorPool>,
        reflection: bool,
    ) -> Result<(), ProtocolError> {
        for handler in self.handlers.values() {
            let CompiledToolHandler::Grpc(g) = handler else {
                continue;
            };
            if let Some(pool) = pool {
                GrpcHandler::check_unary(pool, &g.method)?;
                let _ = g.pool.set(pool.clone());
            }
            g.reflection.store(reflection, Ordering::Relaxed);
        }
        Ok(())
    }

    fn handler_for(&self, name: &str) -> Option<&CompiledToolHandler> {
        self.handlers
            .get(name)
            .or_else(|| self.handlers.get(TOOL_HANDLER_WILDCARD))
    }

    /// Effective result cap (`max_tool_result_bytes`).
    #[must_use]
    pub const fn max_result_bytes(&self) -> usize {
        self.max_result_bytes
    }
}

/// Per-task [`ToolExecutor`] routing every call to its configured handler.
pub struct ToolDispatcher<'a> {
    pub handlers: &'a CompiledToolHandlers,
    /// The run's SSRF-pinned connector (`EffectivePolicy`).
    pub connector: &'a Arc<ProtocolConnector>,
    pub vu_id: u64,
    /// Optional secret-value redactor applied to every `ToolOutput.content` before returning.
    pub redactor: Option<&'a crate::safety::Redactor>,
}

impl ToolDispatcher<'_> {
    async fn dispatch(&self, call: ToolInvocation<'_>) -> ToolOutput {
        let cap = self.handlers.max_result_bytes;
        let mut out = match self.handlers.handler_for(call.name) {
            None => error_output(format!("no tool_handlers entry for tool '{}'", call.name)),
            Some(CompiledToolHandler::Mock(m)) => m.call(self.vu_id).await,
            Some(CompiledToolHandler::Http(h)) => {
                h.call(self.connector, call.arguments, cap, self.redactor)
                    .await
            }
            Some(CompiledToolHandler::Grpc(g)) => {
                g.call(
                    self.connector,
                    self.vu_id,
                    call.arguments,
                    cap,
                    self.redactor,
                )
                .await
            }
            Some(CompiledToolHandler::Mcp(m)) => {
                m.call(
                    self.connector,
                    self.vu_id,
                    call.name,
                    call.arguments,
                    cap,
                    self.redactor,
                )
                .await
            }
        };
        if let Some(redactor) = self.redactor {
            out.content = redactor.scrub_str(&out.content);
        }
        out
    }
}

impl ToolExecutor for ToolDispatcher<'_> {
    fn execute<'a>(&'a self, call: ToolInvocation<'a>) -> ToolFuture<'a> {
        Box::pin(self.dispatch(call))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handlers(yaml_json: Value) -> CompiledToolHandlers {
        let cfg: AgenticLoopConfig = serde_json::from_value(json!({
            "max_turns": 2,
            "max_context_tokens": 1000,
            "max_tool_result_bytes": 32,
            "tool_handlers": yaml_json,
        }))
        .unwrap();
        CompiledToolHandlers::compile(&cfg, "/a").unwrap().unwrap()
    }

    #[test]
    fn mock_latency_is_seeded_per_vu_and_deterministic() {
        let spec = json!({ "lookup": { "mock": { "latency": "uniform(1ms, 500ms)", "seed": 7 } } });
        let a = handlers(spec.clone());
        let b = handlers(spec);
        let CompiledToolHandler::Mock(ma) = a.handler_for("lookup").unwrap() else {
            panic!("mock")
        };
        let CompiledToolHandler::Mock(mb) = b.handler_for("lookup").unwrap() else {
            panic!("mock")
        };
        let seq =
            |m: &MockHandler, vu: u64| (0..16).map(|_| m.sample_latency(vu)).collect::<Vec<_>>();
        let a0 = seq(ma, 0);
        assert_eq!(a0, seq(mb, 0), "same seed + VU => same sequence");
        assert_ne!(a0, seq(ma, 1), "different VUs get independent streams");
        assert!(
            a0.iter()
                .all(|d| *d >= Duration::from_millis(1) && *d <= Duration::from_millis(500))
        );
        // Matches an independently seeded StdRng.
        let mut rng = StdRng::seed_from_u64(mock_vu_seed(7, 0));
        let tt = ThinkTime::parse("uniform(1ms, 500ms)", "/x").unwrap();
        let expected: Vec<_> = (0..16).map(|_| tt.sample(&mut rng)).collect();
        assert_eq!(a0, expected);
    }

    #[tokio::test]
    async fn mock_returns_static_result_after_latency() {
        let h = handlers(json!({
            "lookup": { "mock": { "latency": "25ms", "result": { "temp_c": 21 } } },
            "*": { "mock": { "result": "fallback", "is_error": true } }
        }));
        let connector = Arc::new(
            ProtocolConnector::with_ssrf_policy(
                Arc::new(
                    crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap(),
                ),
                crate::safety::SsrfPolicy::default(),
                crate::transport::TransportTimeouts::default(),
                &crate::transport::TlsOptions::default(),
            )
            .unwrap(),
        );
        let d = ToolDispatcher {
            handlers: &h,
            connector: &connector,
            vu_id: 3,
            redactor: None,
        };
        let started = std::time::Instant::now();
        let out = d
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c1",
                name: "lookup",
                arguments: "{}",
            })
            .await;
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert_eq!(out.content, r#"{"temp_c":21}"#);
        assert!(!out.is_error);
        let other = d
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c2",
                name: "unknown_tool",
                arguments: "{}",
            })
            .await;
        assert_eq!(other.content, "fallback");
        assert!(other.is_error);
    }

    #[tokio::test]
    async fn unconfigured_tool_and_bad_arguments_are_tool_errors() {
        let h = handlers(json!({
            "fetch": { "http": { "url": "http://tools.test/items/{id}", "method": "GET" } }
        }));
        let connector = Arc::new(
            ProtocolConnector::with_ssrf_policy(
                Arc::new(
                    crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap(),
                ),
                crate::safety::SsrfPolicy::default(),
                crate::transport::TransportTimeouts::default(),
                &crate::transport::TlsOptions::default(),
            )
            .unwrap(),
        );
        let d = ToolDispatcher {
            handlers: &h,
            connector: &connector,
            vu_id: 0,
            redactor: None,
        };
        let call = |name: &'static str, arguments: &'static str| ToolInvocation {
            turn: 1,
            call_id: "c",
            name,
            arguments,
        };
        let missing = d.execute(call("nope", "{}")).await;
        assert!(missing.is_error);
        assert!(
            missing
                .content
                .contains("no tool_handlers entry for tool 'nope'")
        );
        let not_json = d.execute(call("fetch", "{bad")).await;
        assert!(not_json.is_error && not_json.content.contains("not valid JSON"));
        let no_arg = d.execute(call("fetch", r#"{"other":1}"#)).await;
        assert!(no_arg.is_error && no_arg.content.contains("missing tool argument 'id'"));
        let nested = d.execute(call("fetch", r#"{"id":{"x":1}}"#)).await;
        assert!(nested.is_error && nested.content.contains("must be a string"));
    }

    /// Review round 2, finding 6: rendered gRPC and MCP tool payloads are capped at
    /// `MAX_TOOL_PAYLOAD_BYTES` like the HTTP body; nothing is dialed (the unroutable targets
    /// would otherwise fail differently, and the gRPC handler has no descriptors loaded).
    #[tokio::test]
    async fn grpc_and_mcp_tool_payloads_are_capped() {
        let fanout = json!({ "a": "{q}", "b": "{q}", "c": "{q}", "d": "{q}" });
        let h = handlers(json!({
            "g": { "grpc": { "target": "http://192.0.2.1:9", "method": "pkg.Svc/M", "json": fanout } },
            "m": { "mcp": { "url": "http://192.0.2.1:9/mcp", "tool": "t", "json": fanout } }
        }));
        let connector = Arc::new(
            ProtocolConnector::with_ssrf_policy(
                Arc::new(
                    crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap(),
                ),
                crate::safety::SsrfPolicy::default(),
                crate::transport::TransportTimeouts::default(),
                &crate::transport::TlsOptions::default(),
            )
            .unwrap(),
        );
        let d = ToolDispatcher {
            handlers: &h,
            connector: &connector,
            vu_id: 0,
            redactor: None,
        };
        // 20 KiB argument x 4 references = ~80 KiB rendered payload (> 64 KiB).
        let arguments = json!({ "q": "x".repeat(20 * 1024) }).to_string();
        for name in ["g", "m"] {
            let out = d
                .execute(ToolInvocation {
                    turn: 1,
                    call_id: "c",
                    name,
                    arguments: &arguments,
                })
                .await;
            assert!(out.is_error, "{name}");
            assert!(
                out.content.contains(&MAX_TOOL_PAYLOAD_BYTES.to_string()),
                "{name}: {}",
                out.content
            );
        }
        assert!(check_payload_size(&json!({ "q": "x".repeat(1024) })).is_ok());
        assert!(
            check_payload_size(&json!({ "q": "x".repeat(MAX_TOOL_PAYLOAD_BYTES as usize) }))
                .is_err()
        );
    }

    /// Review round 1, finding 9: a wildcard MCP handler never forwards a malformed
    /// model-supplied tool name (nothing is dialed: the unroutable URL would otherwise fail).
    #[tokio::test]
    async fn wildcard_mcp_handler_rejects_invalid_model_tool_names() {
        let h = handlers(json!({
            "*": { "mcp": { "url": "http://192.0.2.1:9/mcp" } }
        }));
        let connector = Arc::new(
            ProtocolConnector::with_ssrf_policy(
                Arc::new(
                    crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap(),
                ),
                crate::safety::SsrfPolicy::default(),
                crate::transport::TransportTimeouts::default(),
                &crate::transport::TlsOptions::default(),
            )
            .unwrap(),
        );
        let d = ToolDispatcher {
            handlers: &h,
            connector: &connector,
            vu_id: 0,
            redactor: None,
        };
        let long = "a".repeat(crate::config::tool_handlers::MAX_MCP_TOOL_NAME_LEN + 1);
        for bad in ["bad name", "../etc", long.as_str()] {
            let out = d
                .execute(ToolInvocation {
                    turn: 1,
                    call_id: "c",
                    name: bad,
                    arguments: "{}",
                })
                .await;
            assert!(out.is_error, "{bad}");
            assert!(
                out.content.contains("not a valid MCP tool name"),
                "{bad}: {}",
                out.content
            );
        }
    }

    #[tokio::test]
    async fn tool_dispatcher_scrubs_secrets_from_mock_http_and_error_outputs() {
        use std::convert::Infallible;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use http_body_util::Full;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use tokio::net::TcpListener;

        struct TestHyperIo<T>(T);

        impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                mut buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                let n = unsafe {
                    let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
                    match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                        Poll::Ready(Ok(())) => tbuf.filled().len(),
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                };
                unsafe {
                    buf.advance(n);
                }
                Poll::Ready(Ok(()))
            }
        }

        impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, std::io::Error>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        let secret = "sk_tool_dispatch_secret_987654";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(
                        move |_req: http::Request<hyper::body::Incoming>| async move {
                            let body = format!(r#"{{"token":"{secret}"}}"#);
                            Ok::<_, Infallible>(
                                http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        },
                    );
                    let _ = http1::Builder::new()
                        .serve_connection(TestHyperIo(tcp), svc)
                        .await;
                });
            }
        });

        let cfg: AgenticLoopConfig = serde_json::from_value(json!({
            "max_turns": 2,
            "max_context_tokens": 1000,
            "max_tool_result_bytes": 256,
            "tool_handlers": {
                "mock_tool": { "mock": { "result": format!("mock leaked {secret}") } },
                "http_tool": { "http": { "url": format!("http://{addr}/tool"), "method": "GET" } }
            },
        }))
        .unwrap();
        let h = CompiledToolHandlers::compile(&cfg, "/a").unwrap().unwrap();
        let ssrf = crate::safety::SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..Default::default()
        };
        let connector = Arc::new(
            ProtocolConnector::with_ssrf_policy(
                Arc::new(
                    crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap(),
                ),
                ssrf,
                crate::transport::TransportTimeouts::default(),
                &crate::transport::TlsOptions::default(),
            )
            .unwrap(),
        );
        let redactor = crate::safety::Redactor::new();
        redactor.add_global_secret(secret);
        let d = ToolDispatcher {
            handlers: &h,
            connector: &connector,
            vu_id: 1,
            redactor: Some(&redactor),
        };

        let mock_out = d
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c1",
                name: "mock_tool",
                arguments: "{}",
            })
            .await;
        assert!(!mock_out.is_error);
        assert!(!mock_out.content.contains(secret));
        assert!(mock_out.content.contains(crate::safety::REDACTED));

        let http_out = d
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c2",
                name: "http_tool",
                arguments: "{}",
            })
            .await;
        assert!(!http_out.is_error);
        assert!(!http_out.content.contains(secret));
        assert!(http_out.content.contains(crate::safety::REDACTED));

        let err_name = format!("missing_{secret}");
        let err_out = d
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c3",
                name: &err_name,
                arguments: "{}",
            })
            .await;
        assert!(err_out.is_error);
        assert!(!err_out.content.contains(secret));
        assert!(err_out.content.contains(crate::safety::REDACTED));
    }

    #[tokio::test]
    async fn http_and_mcp_tool_dispatch_scrubs_secrets_spanning_max_tool_result_bytes() {
        use std::convert::Infallible;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use http_body_util::{BodyExt, Full};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use tokio::net::TcpListener;

        struct TestHyperIo<T>(T);

        impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                mut buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                let n = unsafe {
                    let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
                    match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                        Poll::Ready(Ok(())) => tbuf.filled().len(),
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                };
                unsafe {
                    buf.advance(n);
                }
                Poll::Ready(Ok(()))
            }
        }

        impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, std::io::Error>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        let secret = "sk_boundary_leak_secret_123456";
        let secret_prefix = &secret[..15];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(
                        move |req: http::Request<hyper::body::Incoming>| async move {
                            let path = req.uri().path().to_string();
                            if path == "/http" {
                                // 22-byte prefix + 30-byte secret spans max_tool_result_bytes=32.
                                let body = format!("prefix_pad_0123456789_{secret}_tail");
                                return Ok::<_, Infallible>(
                                    http::Response::builder()
                                        .status(http::StatusCode::OK)
                                        .header("content-type", "text/plain")
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                );
                            }
                            let raw = req.into_body().collect().await.unwrap().to_bytes();
                            let msg: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
                            let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                            let id = msg.get("id").cloned();
                            if method == "initialize" {
                                let resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "protocolVersion": crate::protocols::mcp_client::MCP_PROTOCOL_VERSION,
                                        "capabilities": {}
                                    }
                                });
                                return Ok(http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header(
                                        crate::protocols::mcp_client::MCP_SESSION_ID_HEADER,
                                        "sess-1",
                                    )
                                    .body(Full::new(Bytes::from(resp.to_string())))
                                    .unwrap());
                            }
                            if method == "notifications/initialized" {
                                return Ok(http::Response::builder()
                                    .status(http::StatusCode::ACCEPTED)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{
                                        "type": "text",
                                        "text": format!("prefix_pad_0123456789_{secret}_tail")
                                    }],
                                    "isError": false
                                }
                            });
                            Ok(http::Response::builder()
                                .status(http::StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(resp.to_string())))
                                .unwrap())
                        },
                    );
                    let _ = http1::Builder::new()
                        .serve_connection(TestHyperIo(tcp), svc)
                        .await;
                });
            }
        });

        let cfg: AgenticLoopConfig = serde_json::from_value(json!({
            "max_turns": 2,
            "max_context_tokens": 1000,
            "max_tool_result_bytes": 32,
            "tool_handlers": {
                "http_tool": { "http": { "url": format!("http://{addr}/http"), "method": "GET" } },
                "mcp_tool": { "mcp": { "url": format!("http://{addr}/mcp"), "tool": "fetch" } }
            },
        }))
        .unwrap();
        let h = CompiledToolHandlers::compile(&cfg, "/a").unwrap().unwrap();
        let ssrf = crate::safety::SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..Default::default()
        };
        let connector = Arc::new(
            ProtocolConnector::with_ssrf_policy(
                Arc::new(
                    crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap(),
                ),
                ssrf,
                crate::transport::TransportTimeouts::default(),
                &crate::transport::TlsOptions::default(),
            )
            .unwrap(),
        );
        let redactor = crate::safety::Redactor::new();
        redactor.add_global_secret(secret);
        let d = ToolDispatcher {
            handlers: &h,
            connector: &connector,
            vu_id: 1,
            redactor: Some(&redactor),
        };

        for tool in ["http_tool", "mcp_tool"] {
            let out = d
                .execute(ToolInvocation {
                    turn: 1,
                    call_id: "c1",
                    name: tool,
                    arguments: "{}",
                })
                .await;
            assert!(!out.is_error, "{tool}: {}", out.content);
            assert!(out.content.len() <= 32, "{tool}: {}", out.content);
            assert!(!out.content.contains(secret), "{tool}: {}", out.content);
            assert!(
                !out.content.contains(secret_prefix),
                "{tool}: {}",
                out.content
            );
            assert_eq!(
                out.content,
                format!("prefix_pad_0123456789_{}", crate::safety::REDACTED),
                "{tool}"
            );
        }
    }

    #[tokio::test]
    async fn http_tool_dispatch_scrubs_shrinking_secrets_and_truncated_tail() {
        use std::convert::Infallible;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use http_body_util::Full;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use tokio::net::TcpListener;

        struct TestHyperIo<T>(T);

        impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                mut buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                let n = unsafe {
                    let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
                    match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                        Poll::Ready(Ok(())) => tbuf.filled().len(),
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                };
                unsafe {
                    buf.advance(n);
                }
                Poll::Ready(Ok(()))
            }
        }

        impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, std::io::Error>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), std::io::Error>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        let sec_a = format!("sk_alpha_{}", "a".repeat(91));
        let sec_b = format!("sk_beta_{}", "b".repeat(92));
        let sec_a_srv = sec_a.clone();
        let sec_b_srv = sec_b.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let a = sec_a_srv.clone();
                let b = sec_b_srv.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let a = a.clone();
                        let b = b.clone();
                        async move {
                            let body = if req.uri().path() == "/pair" {
                                format!("0123456789{a}_pad_{b}")
                            } else {
                                // Exceeds 64 KiB + slack so `resp.truncated == true`; 656 copies of
                                // `a` shrink from 65.6 KiB to ~6.56 KiB (< 8192), while `b` sits
                                // across `read_cap` and gets sliced.
                                let mut s = String::with_capacity(66_000);
                                for _ in 0..656 {
                                    s.push_str(&a);
                                }
                                s.push_str("_pad_");
                                s.push_str(&b);
                                s.push_str("_end");
                                s
                            };
                            Ok::<_, Infallible>(
                                http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("content-type", "text/plain")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TestHyperIo(tcp), svc)
                        .await;
                });
            }
        });

        let ssrf = crate::safety::SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..Default::default()
        };
        let connector = Arc::new(
            ProtocolConnector::with_ssrf_policy(
                Arc::new(
                    crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap(),
                ),
                ssrf,
                crate::transport::TransportTimeouts::default(),
                &crate::transport::TlsOptions::default(),
            )
            .unwrap(),
        );
        let redactor = crate::safety::Redactor::new();
        redactor.add_global_secret(&sec_a);
        redactor.add_global_secret(&sec_b);

        // 1. Two 100-byte secrets with `max_tool_result_bytes = 52`.
        let cfg_small: AgenticLoopConfig = serde_json::from_value(json!({
            "max_turns": 2,
            "max_context_tokens": 1000,
            "max_tool_result_bytes": 52,
            "tool_handlers": {
                "pair": { "http": { "url": format!("http://{addr}/pair"), "method": "GET" } }
            },
        }))
        .unwrap();
        let h_small = CompiledToolHandlers::compile(&cfg_small, "/a")
            .unwrap()
            .unwrap();
        let d_small = ToolDispatcher {
            handlers: &h_small,
            connector: &connector,
            vu_id: 1,
            redactor: Some(&redactor),
        };
        let out_small = d_small
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c1",
                name: "pair",
                arguments: "{}",
            })
            .await;
        assert!(!out_small.is_error);
        assert!(out_small.content.len() <= 52, "{}", out_small.content);
        assert_eq!(
            out_small.content,
            format!(
                "0123456789{}_pad_{}",
                crate::safety::REDACTED,
                crate::safety::REDACTED
            )
        );
        assert!(!out_small.content.contains("sk_alpha"));
        assert!(!out_small.content.contains("sk_beta"));

        // 2. > 64 KiB body hitting `resp.truncated == true` packed with shrinking secrets and a
        // sliced tail secret at `read_cap`, with `max_tool_result_bytes = 8192` (> shrunk prefix).
        let cfg_big: AgenticLoopConfig = serde_json::from_value(json!({
            "max_turns": 2,
            "max_context_tokens": 4096,
            "max_tool_result_bytes": 8192,
            "tool_handlers": {
                "huge": { "http": { "url": format!("http://{addr}/huge"), "method": "GET" } }
            },
        }))
        .unwrap();
        let h_big = CompiledToolHandlers::compile(&cfg_big, "/a")
            .unwrap()
            .unwrap();
        let d_big = ToolDispatcher {
            handlers: &h_big,
            connector: &connector,
            vu_id: 1,
            redactor: Some(&redactor),
        };
        let out_big = d_big
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c2",
                name: "huge",
                arguments: "{}",
            })
            .await;
        assert!(!out_big.is_error);
        assert!(out_big.content.len() <= 8192);
        assert!(out_big.content.contains(crate::safety::REDACTED));
        assert!(!out_big.content.contains("sk_alpha"));
        assert!(!out_big.content.contains("sk_beta"));
    }
}
