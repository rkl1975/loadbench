//! Single-pass YAML 1.2 specification loader, embedded JSON Schema validator,
//! post-parse `${ENV_VAR}` coercion, typed config structs, and RFC 9535 JSONPath checks.

pub mod checks;
pub mod env;
pub mod lifecycle;
pub mod strict;
pub mod tool_handlers;
pub mod types;

use std::collections::HashMap;
use std::path::Path;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use serde_json::{Map, Number, Value};
use thiserror::Error;

pub use checks::{
    CheckFailure, CompiledJsonPathCheck, compile_jsonpath, evaluate_check, validate_check,
};
pub use env::{EnvLookup, EnvOptions, EnvViolation, ProcessEnv, resolve_and_coerce};
pub use lifecycle::{
    AuthConfig, AwsCredentialSource, AwsSigV4Config, DEFAULT_TOKEN_VAR, JwtAssertionConfig,
    MtlsClientRotationConfig, OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig, Setup,
    Teardown, WORKER_PRELOADED_MTLS_CERT_PATH, WORKER_PRELOADED_MTLS_KEY_PATH,
    WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH, validate_hooks, validate_lifecycle, validate_step,
    validate_step_for_kind,
};
pub use types::{
    AbortOnConfig, AgenticLoopConfig, BackoffStrategy, CheckConfig,
    DEFAULT_MAX_TOOL_CALLS_PER_TURN, DEFAULT_PROMPT_COLUMN, ExecutorKind, ExtractConfig,
    ExtractFailurePolicy, ExtractSource, FeederConfig, FeederMode, FeederObjectStoreConfig,
    GraphQlRequestConfig, GrpcMode, GrpcSpecConfig, GrpcStepConfig, GrpcToolHandlerConfig,
    HookSource, HookSourceKind, HooksConfig, HttpToolHandlerConfig, LlmCustomPaths, LlmProfile,
    LlmRequestConfig, LlmToolConfig, MAX_AGENTIC_CONTEXT_TOKENS, MAX_AGENTIC_TURNS,
    MAX_LLM_TEMPERATURE, MAX_LLM_TOOLS, MAX_REPLAY_SPEED, MAX_TOOL_CALLS_PER_TURN,
    MAX_TOOL_HANDLERS, MAX_TOOL_PAYLOAD_BYTES, MIN_REPLAY_SPEED, McpToolHandlerConfig,
    MetricsServerSpecConfig, MockToolHandlerConfig, OBJECT_STORE_SECRET_CREDENTIAL_KEYS,
    ObjectStoreCredentials, ObjectStoreScheme, OnExhausted, OtlpSpecConfig, PhaseConfig,
    RemoteWriteSpecConfig, ReplayConfig, ReplayFormat, RetryConfig, RhaiScriptSource, SafetyConfig,
    ScenarioConfig, Spec, SpecKind, SsePreset, SseStepConfig, StepConfig, StepProtocol,
    TOOL_HANDLER_WILDCARD, TelemetryConfig, Timeouts, ToolHandlerConfig, WsStepConfig,
    WsSubprotocol, parse_duration,
};

/// Embedded v1 JSON Schema (`https://loadbench.dev/schemas/v1.json`).
pub const SPEC_V1_SCHEMA_JSON: &str = include_str!("../../../../schemas/loadbench-spec.v1.json");

/// Maximum allowed raw YAML input size (1 MiB).
pub const MAX_YAML_BYTES: usize = 1024 * 1024;
/// Maximum allowed YAML nesting depth.
pub const MAX_YAML_DEPTH: usize = 64;
/// Maximum allowed total AST nodes (mitigates YAML alias-expansion / billion-laughs bombs).
pub const MAX_YAML_NODES: usize = 16_384;

/// 1-based source line and column span for a YAML node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSpan {
    pub line: usize,
    pub col: usize,
}

/// A single schema validation failure mapped back to its YAML source location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    pub instance_path: String,
    pub span: Option<SourceSpan>,
    pub message: String,
}

/// Result of parsing and validating a `loadbench.yaml` document.
#[derive(Debug, Clone)]
pub struct ValidatedDocument {
    pub value: Value,
    pub spans: HashMap<String, SourceSpan>,
}

/// Result of full spec validation including `${ENV_VAR}` interpolation, scalar coercion,
/// post-coercion schema re-validation, and typed [`Spec`] deserialization.
#[derive(Debug, Clone)]
pub struct ValidatedSpec {
    pub document: ValidatedDocument,
    pub spec: Option<Spec>,
    pub has_unresolved_env: bool,
    pub resolved_secrets: Vec<String>,
}

/// Errors produced during spec loading and validation (mapped to CLI exit code `3`).
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read spec file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("YAML input exceeds maximum size of {max_bytes} bytes (got {actual_bytes} bytes)")]
    InputTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
    #[error("YAML parse error: {0}")]
    YamlParse(String),
    #[error("YAML document must contain exactly one non-empty document (found {0})")]
    DocumentCount(usize),
    #[error("YAML nesting depth exceeded maximum of {max_depth}")]
    MaxDepthExceeded { max_depth: usize },
    #[error("YAML node/alias budget exceeded maximum of {max_nodes} nodes")]
    MaxNodesExceeded { max_nodes: usize },
    #[error("unsupported YAML construct at {span:?}: {detail}")]
    UnsupportedYaml {
        span: SourceSpan,
        detail: &'static str,
    },
    #[error("embedded JSON Schema is invalid: {0}")]
    InternalSchema(String),
    #[error("spec failed JSON Schema validation with {count} error(s)", count = .0.len())]
    SchemaValidation(Vec<SchemaViolation>),
    #[error("environment variable resolution/coercion failed with {count} error(s)", count = .0.len())]
    EnvResolution(Vec<EnvViolation>),
    #[error("semantic validation failed at [{instance_path}]: {message}")]
    SemanticValidation {
        instance_path: String,
        message: String,
    },
    #[error(
        "unsupported feature at [{path}]: '{feature}' is disabled in this build for '{capability}'; rebuild with '--features {feature}' or '--all-features'"
    )]
    UnsupportedFeature {
        feature: &'static str,
        capability: &'static str,
        path: String,
    },
    #[error("failed to deserialize typed spec: {0}")]
    Deserialization(String),
    #[error(transparent)]
    LabelCardinality(#[from] crate::metrics::CardinalityError),
}

impl ConfigError {
    /// Return the primary [`SourceSpan`] associated with this error, if any.
    #[must_use]
    pub fn span(&self) -> Option<SourceSpan> {
        match self {
            Self::UnsupportedYaml { span, .. } => Some(*span),
            Self::SchemaValidation(violations) => violations.iter().find_map(|v| v.span),
            Self::EnvResolution(violations) => violations.iter().find_map(|v| v.span),
            _ => None,
        }
    }
}

/// Read and validate a `loadbench.yaml` file from disk, including `${ENV_VAR}` resolution,
/// scalar coercion, post-coercion schema re-validation, and typed [`Spec`] validation.
pub fn validate_file_with_env(
    path: &Path,
    env: &dyn EnvLookup,
    options: EnvOptions,
) -> Result<ValidatedSpec, ConfigError> {
    let raw = read_spec_file(path)?;
    validate_str_with_env(&raw, env, options)
}

/// Read and validate a `loadbench.yaml` file from disk.
pub fn validate_file(path: &Path) -> Result<ValidatedDocument, ConfigError> {
    let raw = read_spec_file(path)?;
    validate_str(&raw)
}

fn read_spec_file(path: &Path) -> Result<String, ConfigError> {
    let meta = std::fs::metadata(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if meta.len() > MAX_YAML_BYTES as u64 {
        return Err(ConfigError::InputTooLarge {
            max_bytes: MAX_YAML_BYTES,
            actual_bytes: usize::try_from(meta.len()).unwrap_or(usize::MAX),
        });
    }
    std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Parse YAML 1.2 in a single pass with `saphyr`, validate against the embedded v1 JSON Schema,
/// resolve `${ENV_VAR}` placeholders with scalar coercion, re-validate the coerced JSON value
/// (without echoing resolved secret values), and deserialize/validate the typed [`Spec`].
pub fn validate_str_with_env(
    yaml: &str,
    env: &dyn EnvLookup,
    options: EnvOptions,
) -> Result<ValidatedSpec, ConfigError> {
    let initial = validate_str(yaml)?;
    let resolved = env::resolve_and_coerce(&initial.value, &initial.spans, env, options)?;

    // Post-coercion schema re-validation (redacting any resolved env values from error messages).
    validate_against_schema(&resolved.value, &initial.spans, &resolved.resolved_secrets)?;

    let spec = if !resolved.has_unresolved {
        let parsed: Spec = serde_json::from_value(resolved.value.clone())
            .map_err(|e| ConfigError::Deserialization(e.to_string()))?;
        validate_spec(&parsed)?;
        if parsed.kind == SpecKind::Replay {
            replay_config_from_value(&resolved.value)?;
        }
        Some(parsed)
    } else if let Ok(parsed) = serde_json::from_value::<Spec>(resolved.value.clone()) {
        check_spec_features(&parsed)?;
        validate_spec_semantics_inner(&parsed, true)?;
        if parsed.kind == SpecKind::Replay {
            let mut normalized = resolved.value.clone();
            normalize_unresolved_placeholders_for_semantics(&mut normalized);
            replay_config_from_value(&normalized)?;
        }
        Some(parsed)
    } else {
        check_value_features(&resolved.value)?;
        let mut normalized = resolved.value.clone();
        normalize_unresolved_placeholders_for_semantics(&mut normalized);
        let normalized_for_replay = (normalized.get("kind").and_then(Value::as_str)
            == Some("replay"))
        .then(|| normalized.clone());
        let parsed: Spec = serde_json::from_value(normalized)
            .map_err(|e| ConfigError::Deserialization(e.to_string()))?;
        validate_spec_semantics_inner(&parsed, true)?;
        if let Some(replay_doc) = normalized_for_replay.as_ref() {
            replay_config_from_value(replay_doc)?;
        }
        None
    };

    Ok(ValidatedSpec {
        document: ValidatedDocument {
            value: resolved.value,
            spans: initial.spans,
        },
        spec,
        has_unresolved_env: resolved.has_unresolved,
        resolved_secrets: resolved.resolved_secrets,
    })
}

/// Parse YAML 1.2 in a single pass with `saphyr` and validate against the embedded v1 JSON Schema.
pub fn validate_str(yaml: &str) -> Result<ValidatedDocument, ConfigError> {
    validate_str_with_options(yaml, false, crate::metrics::DEFAULT_MAX_LABEL_CARDINALITY)
}

/// Parse YAML 1.2, validate against the embedded v1 JSON Schema, and enforce label cardinality caps.
pub fn validate_str_with_options(
    yaml: &str,
    include_phase_timings: bool,
    max_label_cardinality: usize,
) -> Result<ValidatedDocument, ConfigError> {
    if yaml.len() > MAX_YAML_BYTES {
        return Err(ConfigError::InputTooLarge {
            max_bytes: MAX_YAML_BYTES,
            actual_bytes: yaml.len(),
        });
    }

    let docs =
        MarkedYaml::load_from_str(yaml).map_err(|e| ConfigError::YamlParse(e.to_string()))?;
    if docs.len() != 1 {
        return Err(ConfigError::DocumentCount(docs.len()));
    }

    let mut spans = HashMap::new();
    let mut node_count = 0usize;
    let value = marked_to_json(&docs[0], "", 0, &mut node_count, &mut spans)?;

    validate_against_schema(&value, &spans, &[])?;
    // Raw (pre-`${ENV}`) check: feeder object-store credentials must be env placeholders.
    if let Some((instance_path, message)) = types::find_literal_object_store_secret(&value) {
        return Err(ConfigError::SchemaValidation(vec![SchemaViolation {
            span: spans.get(&instance_path).copied(),
            instance_path,
            message,
        }]));
    }
    crate::metrics::validate_spec_json_cardinality(
        &value,
        include_phase_timings,
        max_label_cardinality,
    )?;

    Ok(ValidatedDocument { value, spans })
}

fn validate_against_schema(
    value: &Value,
    spans: &HashMap<String, SourceSpan>,
    resolved_secrets: &[String],
) -> Result<(), ConfigError> {
    let schema_val: Value = serde_json::from_str(SPEC_V1_SCHEMA_JSON)
        .map_err(|e| ConfigError::InternalSchema(e.to_string()))?;
    let validator = jsonschema::validator_for(&schema_val)
        .map_err(|e| ConfigError::InternalSchema(e.to_string()))?;

    let violations: Vec<SchemaViolation> = validator
        .iter_errors(value)
        .map(|err| {
            let instance_path = err.instance_path().to_string();
            let span = spans.get(&instance_path).copied();
            let raw_msg = err.to_string();
            let message = if resolved_secrets.is_empty() {
                raw_msg
            } else {
                env::redact_resolved_values(&raw_msg, resolved_secrets)
            };
            SchemaViolation {
                instance_path,
                span,
                message,
            }
        })
        .collect();

    if !violations.is_empty() {
        return Err(ConfigError::SchemaValidation(violations));
    }

    Ok(())
}

/// Cargo optional feature flags compiled into this `loadbench-core` build.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompiledFeatures {
    pub protocols: bool,
    pub http3: bool,
    pub telemetry: bool,
    pub scripting: bool,
    /// Built with the `llm` feature (LLM streaming telemetry, `kind: llm`, `sse.profile`).
    pub llm: bool,
    /// Understands v0.5 spec fields; always `true` in this build. Cluster workers older than
    /// v0.5 report `false` and are refused for specs that need it.
    pub m5_spec: bool,
    /// Built with the `wasm-hooks` feature (fuel-metered `wasmi` hook runtime, M9).
    pub wasm_hooks: bool,
    /// Built with the `object-store` feature (SSRF-pinned remote object-store feeders, M9).
    pub object_store: bool,
    /// Understands explicit `Some(0)` vs absent `max_rps` / `max_in_flight` ceilings on the
    /// cluster wire (`StartRunCommand.max_in_flight_limit` / `max_rps_limit`).
    pub ceiling_presence: bool,
}

impl CompiledFeatures {
    /// Return the optional Cargo feature flags enabled in the current binary.
    #[must_use]
    pub const fn current() -> Self {
        Self {
            protocols: cfg!(feature = "protocols"),
            http3: cfg!(feature = "http3"),
            telemetry: cfg!(feature = "telemetry"),
            scripting: cfg!(feature = "scripting"),
            llm: cfg!(feature = "llm"),
            m5_spec: true,
            wasm_hooks: cfg!(feature = "wasm-hooks"),
            object_store: cfg!(feature = "object-store"),
            ceiling_presence: true,
        }
    }

    /// Returns `true` if `feature` (`"protocols" | "http3" | "telemetry" | "scripting" | "llm" |
    /// "m5-spec" | "wasm-hooks" | "object-store" | "object_store" | "ceiling-presence" |
    /// "ceiling_presence"`) is enabled.
    #[must_use]
    pub fn supports(&self, feature: &str) -> bool {
        match feature {
            "protocols" => self.protocols,
            "http3" => self.http3,
            "telemetry" => self.telemetry,
            "scripting" => self.scripting,
            "llm" => self.llm,
            "m5-spec" => self.m5_spec,
            "wasm-hooks" => self.wasm_hooks,
            "object-store" | "object_store" => self.object_store,
            "ceiling-presence" | "ceiling_presence" => self.ceiling_presence,
            _ => false,
        }
    }

    /// Return the subset of `required` feature names that this build does not support.
    #[must_use]
    pub fn missing_from(&self, required: &[&'static str]) -> Vec<&'static str> {
        required
            .iter()
            .copied()
            .filter(|feature| !self.supports(feature))
            .collect()
    }
}

/// Inspect a [`Spec`] and return the list of optional Cargo features required to execute it,
/// as `(feature_name, capability_name, json_pointer_path)` tuples.
#[must_use]
pub fn required_spec_features(spec: &Spec) -> Vec<(&'static str, &'static str, String)> {
    let mut required = Vec::new();

    // 1. protocols
    let mut proto_req: Option<(&'static str, String)> = match spec.kind {
        SpecKind::Grpc => Some(("grpc", "/kind".to_string())),
        SpecKind::Ws => Some(("ws", "/kind".to_string())),
        SpecKind::Sse => Some(("sse", "/kind".to_string())),
        SpecKind::Llm => Some(("llm", "/kind".to_string())),
        SpecKind::Http | SpecKind::Http3 | SpecKind::Mixed | SpecKind::Replay => None,
    };
    if proto_req.is_none() && spec.grpc.is_some() {
        proto_req = Some(("grpc", "/grpc".to_string()));
    }
    if proto_req.is_none() {
        for (idx, step) in spec.setup.iter().enumerate() {
            if let Some(found) = first_step_protocol_feature(step, &format!("/setup/{idx}")) {
                proto_req = Some(found);
                break;
            }
        }
    }
    if proto_req.is_none() {
        for (idx, step) in spec.teardown.iter().enumerate() {
            if let Some(found) = first_step_protocol_feature(step, &format!("/teardown/{idx}")) {
                proto_req = Some(found);
                break;
            }
        }
    }
    if proto_req.is_none()
        && let Some(step) = spec.auth.as_ref().and_then(|a| a.step.as_ref())
    {
        proto_req = first_step_protocol_feature(step, "/auth/step");
    }
    if proto_req.is_none() {
        'scenarios_proto: for (s_idx, scenario) in spec.scenarios.iter().enumerate() {
            for (st_idx, step) in scenario.steps.iter().enumerate() {
                if let Some(found) =
                    first_step_protocol_feature(step, &format!("/scenarios/{s_idx}/steps/{st_idx}"))
                {
                    proto_req = Some(found);
                    break 'scenarios_proto;
                }
            }
        }
    }
    if let Some((capability, path)) = proto_req {
        required.push(("protocols", capability, path));
    }

    // 1b. llm (`kind: llm`, any step with `sse.profile`/`llm`/`agentic_loop`, or any
    // spec-level LLM cost cap / pricing table); the feature implies `protocols`.
    if spec.kind == SpecKind::Llm {
        required.push(("llm", "llm", "/kind".to_string()));
    } else if let Some((path, sse)) = all_spec_steps(spec).find_map(|(path, step)| {
        step.sse
            .as_ref()
            .filter(|s| s.profile.is_some() || s.llm.is_some() || s.agentic_loop.is_some())
            .map(|s| (path, s))
    }) {
        let field = if sse.profile.is_some() {
            "profile"
        } else if sse.llm.is_some() {
            "llm"
        } else {
            "agentic_loop"
        };
        required.push(("llm", "llm", format!("{path}/sse/{field}")));
    } else if spec.safety.max_estimated_cost_usd.is_some() {
        required.push((
            "llm",
            "max_estimated_cost_usd",
            "/safety/max_estimated_cost_usd".to_string(),
        ));
    } else if !spec.pricing.is_empty() {
        required.push(("llm", "pricing", "/pricing".to_string()));
    }

    // 2. http3
    if spec.kind == SpecKind::Http3 {
        required.push(("http3", "http3", "/kind".to_string()));
    } else if let Some((path, _)) =
        scenario_steps(spec).find(|(_, step)| step.protocol == Some(StepProtocol::Http3))
    {
        required.push(("http3", "http3", format!("{path}/protocol")));
    }

    // 3. telemetry
    if let Some(tel) = &spec.telemetry {
        let (capability, path) = if tel.prometheus_remote_write.is_some() {
            (
                "prometheus_remote_write",
                "/telemetry/prometheus_remote_write",
            )
        } else if tel.otlp.is_some() {
            ("otlp", "/telemetry/otlp")
        } else if tel.metrics_server.is_some() {
            ("metrics_server", "/telemetry/metrics_server")
        } else {
            ("telemetry", "/telemetry")
        };
        required.push(("telemetry", capability, path.to_string()));
    }

    // 4. scripting (Rhai hook values) and wasm-hooks (WASM hook values)
    let blocks = spec_hooks_blocks(spec);
    if let Some((path, _)) = blocks.iter().find(|(_, hooks)| hooks.needs_rhai()) {
        required.push(("scripting", "hooks", path.clone()));
    }
    if let Some(path) = blocks.iter().find_map(|(path, hooks)| {
        hooks
            .sources()
            .find(|(_, src)| src.is_wasm())
            .map(|(field, src)| {
                let key = if src.wasm_path.is_some() {
                    "wasm_path"
                } else {
                    "wasm_inline"
                };
                format!("{path}/{field}/{key}")
            })
    }) {
        required.push(("wasm-hooks", "wasm_hooks", path));
    }

    // 5. object-store (remote feeder URIs or feeder `object_store` auth blocks)
    if let Some((name, cfg)) = spec
        .feeders
        .iter()
        .find(|(_, cfg)| crate::feeders::is_remote_uri(&cfg.path) || cfg.object_store.is_some())
    {
        let pointer = if crate::feeders::is_remote_uri(&cfg.path) {
            format!("/feeders/{}/path", escape_json_pointer(name))
        } else {
            format!("/feeders/{}/object_store", escape_json_pointer(name))
        };
        required.push(("object-store", "object_store", pointer));
    }

    // 6. v0.5 spec fields, which older cluster workers would silently ignore.
    if let Some((capability, path)) = first_v05_field(spec) {
        required.push(("m5-spec", capability, path));
    }

    required
}

/// Every `hooks` block in `spec` with its JSON pointer, in document order (spec-wide, setup,
/// teardown, auth step, scenario steps).
#[must_use]
pub fn spec_hooks_blocks(spec: &Spec) -> Vec<(String, &HooksConfig)> {
    let mut out = Vec::new();
    if let Some(hooks) = &spec.hooks {
        out.push(("/hooks".to_string(), hooks));
    }
    for (idx, step) in spec.setup.iter().enumerate() {
        if let Some(hooks) = &step.hooks {
            out.push((format!("/setup/{idx}/hooks"), hooks));
        }
    }
    for (idx, step) in spec.teardown.iter().enumerate() {
        if let Some(hooks) = &step.hooks {
            out.push((format!("/teardown/{idx}/hooks"), hooks));
        }
    }
    if let Some(hooks) = spec
        .auth
        .as_ref()
        .and_then(|a| a.step.as_ref())
        .and_then(|st| st.hooks.as_ref())
    {
        out.push(("/auth/step/hooks".to_string(), hooks));
    }
    for (s_idx, scenario) in spec.scenarios.iter().enumerate() {
        for (st_idx, step) in scenario.steps.iter().enumerate() {
            if let Some(hooks) = &step.hooks {
                out.push((format!("/scenarios/{s_idx}/steps/{st_idx}/hooks"), hooks));
            }
        }
    }
    out
}

/// Whether any hook value in `spec` is a WASM module (`wasm_path` / `wasm_inline`).
#[must_use]
pub fn spec_has_wasm_hooks(spec: &Spec) -> bool {
    spec_hooks_blocks(spec).iter().any(|(_, h)| h.has_wasm())
}

/// First v0.5-only construct in `spec`, as `(capability, json_pointer)`.
fn first_v05_field(spec: &Spec) -> Option<(&'static str, String)> {
    if spec.kind == SpecKind::Mixed {
        return Some(("mixed", "/kind".to_string()));
    }
    let lifecycle = spec
        .setup
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("/setup/{i}"), s))
        .chain(
            spec.teardown
                .iter()
                .enumerate()
                .map(|(i, s)| (format!("/teardown/{i}"), s)),
        )
        .chain(
            spec.auth
                .iter()
                .filter_map(|a| a.step.as_ref())
                .map(|st| ("/auth/step".to_string(), st)),
        );
    for (path, step) in scenario_steps(spec).chain(lifecycle) {
        if let Some(found) = step_v05_field(step) {
            return Some((found, path));
        }
    }
    None
}

fn step_v05_field(step: &StepConfig) -> Option<&'static str> {
    if step.target.is_some() || step.protocol.is_some() {
        return Some("step target/protocol");
    }
    if step
        .extract
        .values()
        .any(|e| !matches!(e.source, ExtractSource::JsonPath(_)))
    {
        return Some("header/grpc_metadata extract");
    }
    if step.checks.iter().any(|c| {
        c.min_messages.is_some() || c.max_messages.is_some() || c.graphql_no_errors.is_some()
    }) {
        return Some("min_messages/max_messages/graphql_no_errors check");
    }
    if let Some(grpc) = &step.grpc
        && (grpc.mode != GrpcMode::Unary
            || !grpc.messages.is_empty()
            || grpc.stream_feeder.is_some()
            || grpc.send_interval.is_some()
            || grpc.max_messages.is_some())
    {
        return Some("grpc streaming");
    }
    if let Some(ws) = &step.ws
        && (ws.subprotocol.is_some()
            || ws.graphql.is_some()
            || ws.connection_init.is_some()
            || ws.max_events.is_some())
    {
        return Some("ws subprotocol");
    }
    if let Some(sse) = &step.sse
        && (sse.preset.is_some() || sse.graphql.is_some())
    {
        return Some("sse preset");
    }
    None
}

/// Iterate over every scenario step with its JSON pointer.
fn scenario_steps(spec: &Spec) -> impl Iterator<Item = (String, &StepConfig)> {
    spec.scenarios.iter().enumerate().flat_map(|(s_idx, sc)| {
        sc.steps
            .iter()
            .enumerate()
            .map(move |(st_idx, step)| (format!("/scenarios/{s_idx}/steps/{st_idx}"), step))
    })
}

/// Returns `true` if any scenario step defines a `grpc` block.
#[must_use]
pub fn spec_has_grpc_steps(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| step.grpc.is_some())
}

/// Returns `true` if any scenario step's `sse.agentic_loop` has a gRPC tool handler (these reuse
/// the spec-level `grpc` descriptor configuration).
#[must_use]
pub fn spec_has_grpc_tool_handlers(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| {
        step.sse
            .as_ref()
            .and_then(|s| s.agentic_loop.as_ref())
            .is_some_and(|a| a.tool_handlers.values().any(|h| h.grpc.is_some()))
    })
}

/// Returns `true` if any scenario step defines a `ws` block.
#[must_use]
pub fn spec_has_ws_steps(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| step.ws.is_some())
}

/// Returns `true` when executing `spec` requires gRPC descriptors (`kind: grpc`, or `kind: mixed`
/// with at least one `grpc` step).
#[must_use]
pub fn spec_requires_grpc(spec: &Spec) -> bool {
    spec.kind == SpecKind::Grpc || (spec.kind == SpecKind::Mixed && spec_has_grpc_steps(spec))
}

/// Returns `true` when executing `spec` opens WebSockets (`kind: ws`, or `kind: mixed` with at
/// least one `ws` step).
#[must_use]
pub fn spec_requires_ws(spec: &Spec) -> bool {
    spec.kind == SpecKind::Ws || (spec.kind == SpecKind::Mixed && spec_has_ws_steps(spec))
}

/// Distinct base URLs dialed by gRPC steps, in first-use order.
#[must_use]
pub fn grpc_step_targets(spec: &Spec) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_, step) in scenario_steps(spec).filter(|(_, step)| step.grpc.is_some()) {
        let target = step.effective_target(spec.kind, SpecKind::Grpc, &spec.target);
        if !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// Distinct base URLs dialed by scenario steps, in first-use order.
#[must_use]
pub fn scenario_targets(spec: &Spec) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (path, step) in scenario_steps(spec) {
        let Ok(kind) = step.resolve_kind(spec.kind, &path) else {
            continue;
        };
        let target = step.effective_target(spec.kind, kind, &spec.target);
        if !out.iter().any(|(_, t)| *t == target) {
            let pointer = if step.target.is_some() {
                format!("{path}/target")
            } else {
                "/target".to_string()
            };
            out.push((pointer, target));
        }
    }
    out
}

/// Iterate over `setup`, `teardown`, `auth`, and scenario steps with their JSON pointers.
pub(crate) fn all_spec_steps(spec: &Spec) -> impl Iterator<Item = (String, &StepConfig)> {
    spec.setup
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("/setup/{i}"), s))
        .chain(
            spec.teardown
                .iter()
                .enumerate()
                .map(|(i, s)| (format!("/teardown/{i}"), s)),
        )
        .chain(
            spec.auth
                .iter()
                .filter_map(|a| a.step.as_ref())
                .map(|st| ("/auth/step".to_string(), st)),
        )
        .chain(scenario_steps(spec))
}

fn step_full_url_fields<'a>(pointer: &str, step: &'a StepConfig) -> Vec<(String, &'a str)> {
    let mut urls = Vec::new();
    for (field, val) in [
        ("get", step.get.as_deref()),
        ("post", step.post.as_deref()),
        ("put", step.put.as_deref()),
        ("patch", step.patch.as_deref()),
        ("delete", step.delete.as_deref()),
        ("head", step.head.as_deref()),
        ("ws/path", step.ws.as_ref().and_then(|w| w.path.as_deref())),
        ("sse/path", step.sse.as_ref().map(|s| s.path.as_str())),
    ] {
        if let Some(raw) = val
            && crate::engine::lifecycle::is_full_url(raw)
        {
            urls.push((format!("{pointer}/{field}"), raw));
        }
    }
    urls
}

fn should_skip_templated_url(raw: &str, allow_unresolved_placeholders: bool) -> bool {
    let has_env = allow_unresolved_placeholders && raw.contains("${");
    let has_tmpl = raw.contains("{{");
    if !has_env && !has_tmpl {
        return false;
    }
    match url::Url::parse(raw) {
        Ok(parsed) => parsed
            .host_str()
            .is_none_or(|h| (has_env && h.contains("${")) || (has_tmpl && h.contains("{{"))),
        Err(_) => true,
    }
}

fn validate_url_against_policy(
    raw: &str,
    instance_path: &str,
    policy: &crate::safety::SsrfPolicy,
    allow_unresolved_placeholders: bool,
    check_ip_cidr: bool,
) -> Result<(), ConfigError> {
    if should_skip_templated_url(raw, allow_unresolved_placeholders) {
        return Ok(());
    }
    let invalid = |message: String| ConfigError::SemanticValidation {
        instance_path: instance_path.to_string(),
        message,
    };
    let url = url::Url::parse(raw).map_err(|e| invalid(format!("invalid URL '{raw}': {e}")))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| invalid(format!("URL '{raw}' must include a host")))?;
    policy
        .validate_host(host)
        .map_err(|e| invalid(e.to_string()))?;
    if check_ip_cidr {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            let default_port = match url.scheme() {
                "https" | "wss" | "grpcs" => 443,
                _ => 80,
            };
            policy
                .validate_ip(ip, url.port().unwrap_or(default_port))
                .map_err(|e| invalid(e.to_string()))?;
        }
    }
    Ok(())
}

/// Validate `spec.target`, every step's `target` override, and any full-URL step path
/// (`get`/`post`/`put`/`patch`/`delete`/`head`/`ws.path`/`sse.path`) across `setup`, `teardown`,
/// `auth`, and `scenarios` against `policy` before DNS.
pub fn validate_step_targets(
    spec: &Spec,
    policy: &crate::safety::SsrfPolicy,
) -> Result<(), ConfigError> {
    validate_step_targets_with_options(spec, policy, false)
}

fn validate_step_targets_with_options(
    spec: &Spec,
    policy: &crate::safety::SsrfPolicy,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    if policy.has_host_restrictions() {
        validate_url_against_policy(
            &spec.target,
            "/target",
            policy,
            allow_unresolved_placeholders,
            false,
        )?;
    }
    for (pointer, step) in all_spec_steps(spec) {
        if let Some(target) = &step.target {
            validate_url_against_policy(
                target,
                &format!("{pointer}/target"),
                policy,
                allow_unresolved_placeholders,
                true,
            )?;
        }
        // Live `agentic_loop` tool handlers: their origins are static YAML and must pass the
        // same SSRF policy (host allowlist and IP-literal CIDR rules) before any load.
        if let Some(agentic) = step.sse.as_ref().and_then(|s| s.agentic_loop.as_ref()) {
            let base = format!("{pointer}/sse/agentic_loop");
            for (field_path, raw_url) in tool_handlers::tool_handler_urls(agentic, &base) {
                validate_url_against_policy(
                    raw_url,
                    &field_path,
                    policy,
                    allow_unresolved_placeholders,
                    true,
                )?;
            }
        }
        if policy.has_host_restrictions() {
            for (field_path, raw_url) in step_full_url_fields(&pointer, step) {
                validate_url_against_policy(
                    raw_url,
                    &field_path,
                    policy,
                    allow_unresolved_placeholders,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

fn first_step_protocol_feature(
    step: &StepConfig,
    step_path: &str,
) -> Option<(&'static str, String)> {
    if step.grpc.is_some() {
        Some(("grpc", format!("{step_path}/grpc")))
    } else if step.ws.is_some() {
        Some(("ws", format!("{step_path}/ws")))
    } else if step.sse.is_some() {
        Some(("sse", format!("{step_path}/sse")))
    } else {
        None
    }
}

/// Verify that every optional capability used by [`Spec`] is compiled into this build.
///
/// Always fails fast with [`ConfigError::UnsupportedFeature`] instead of silently ignoring
/// disabled features (`protocols`, `http3`, `telemetry`, `scripting`).
pub fn check_spec_features(spec: &Spec) -> Result<(), ConfigError> {
    check_spec_features_against(spec, CompiledFeatures::current())
}

/// [`check_spec_features`] against an explicit feature set (e.g. a slim build's).
pub fn check_spec_features_against(
    spec: &Spec,
    compiled: CompiledFeatures,
) -> Result<(), ConfigError> {
    for (feature, capability, path) in required_spec_features(spec) {
        if !compiled.supports(feature) {
            return Err(ConfigError::UnsupportedFeature {
                feature,
                capability,
                path,
            });
        }
    }
    Ok(())
}

/// Inspect an [`EffectivePolicy`](crate::safety::EffectivePolicy) and return the optional Cargo
/// features required to enforce it (`("llm", capability, path)` when an active LLM cost cap
/// or pricing floor is configured).
#[must_use]
pub fn required_policy_features(
    effective: &crate::safety::EffectivePolicy,
) -> Vec<(&'static str, &'static str, String)> {
    let mut required = Vec::new();
    if effective.max_estimated_cost_usd.is_some() {
        required.push((
            "llm",
            "llm_cost_cap",
            "/safety/max_estimated_cost_usd".to_string(),
        ));
    } else if !effective.pricing.is_empty() {
        required.push(("llm", "llm_pricing", "/pricing".to_string()));
    }
    required
}

/// Verify that every optional capability required by
/// [`EffectivePolicy`](crate::safety::EffectivePolicy) is compiled into this build.
pub fn check_policy_features(
    effective: &crate::safety::EffectivePolicy,
) -> Result<(), ConfigError> {
    check_policy_features_against(effective, CompiledFeatures::current())
}

/// [`check_policy_features`] against an explicit feature set (e.g. a slim build's).
pub fn check_policy_features_against(
    effective: &crate::safety::EffectivePolicy,
    compiled: CompiledFeatures,
) -> Result<(), ConfigError> {
    for (feature, capability, path) in required_policy_features(effective) {
        if !compiled.supports(feature) {
            return Err(ConfigError::UnsupportedFeature {
                feature,
                capability,
                path,
            });
        }
    }
    Ok(())
}

/// Combined optional Cargo features required to execute `spec` under `effective` (merging
/// [`required_spec_features`] and [`required_policy_features`] without duplicate feature
/// entries).
#[must_use]
pub fn required_run_features(
    spec: &Spec,
    effective: &crate::safety::EffectivePolicy,
) -> Vec<(&'static str, &'static str, String)> {
    let mut required = required_spec_features(spec);
    for item in required_policy_features(effective) {
        if !required.iter().any(|(feature, _, _)| *feature == item.0) {
            required.push(item);
        }
    }
    required
}

/// Verify that every optional capability used by a raw JSON spec [`Value`] is compiled into this
/// build.
///
/// Mirrors [`check_spec_features`] for documents that contain unresolved `${ENV_VAR}` placeholders
/// in typed (`intOrEnv`/`numberOrEnv`/`boolOrEnv`) fields and cannot yet deserialize into [`Spec`].
pub fn check_value_features(value: &Value) -> Result<(), ConfigError> {
    check_value_features_against(value, CompiledFeatures::current())
}

/// [`check_value_features`] against an explicit feature set (e.g. a slim build's).
pub fn check_value_features_against(
    value: &Value,
    compiled: CompiledFeatures,
) -> Result<(), ConfigError> {
    // Checked before `protocols`: `llm` implies `protocols`, so naming `llm` is the actionable fix.
    if !compiled.llm {
        if value.get("kind").and_then(Value::as_str) == Some("llm") {
            return Err(ConfigError::UnsupportedFeature {
                feature: "llm",
                capability: "llm",
                path: "/kind".to_string(),
            });
        }
        let llm_field = |step: &Value| -> Option<&'static str> {
            let sse = step.get("sse")?;
            ["profile", "llm", "agentic_loop"]
                .into_iter()
                .find(|k| sse.get(*k).is_some_and(|p| !p.is_null()))
        };
        let mut groups: Vec<(String, &Value)> = Vec::new();
        for key in ["setup", "teardown"] {
            for (idx, step) in value
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                groups.push((format!("/{key}/{idx}"), step));
            }
        }
        if let Some(step) = value.get("auth").and_then(|a| a.get("step")) {
            groups.push(("/auth/step".to_string(), step));
        }
        for (s_idx, scenario) in value
            .get("scenarios")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            for (st_idx, step) in scenario
                .get("steps")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                groups.push((format!("/scenarios/{s_idx}/steps/{st_idx}"), step));
            }
        }
        for (path, step) in groups {
            if let Some(field) = llm_field(step) {
                return Err(ConfigError::UnsupportedFeature {
                    feature: "llm",
                    capability: "llm",
                    path: format!("{path}/sse/{field}"),
                });
            }
        }
        if value
            .pointer("/safety/max_estimated_cost_usd")
            .is_some_and(|v| !v.is_null())
        {
            return Err(ConfigError::UnsupportedFeature {
                feature: "llm",
                capability: "max_estimated_cost_usd",
                path: "/safety/max_estimated_cost_usd".to_string(),
            });
        }
        if value
            .get("pricing")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty())
        {
            return Err(ConfigError::UnsupportedFeature {
                feature: "llm",
                capability: "pricing",
                path: "/pricing".to_string(),
            });
        }
    }

    if !compiled.protocols {
        if let Some(kind) = value.get("kind").and_then(Value::as_str) {
            match kind {
                "grpc" => {
                    return Err(ConfigError::UnsupportedFeature {
                        feature: "protocols",
                        capability: "grpc",
                        path: "/kind".to_string(),
                    });
                }
                "ws" => {
                    return Err(ConfigError::UnsupportedFeature {
                        feature: "protocols",
                        capability: "ws",
                        path: "/kind".to_string(),
                    });
                }
                "sse" => {
                    return Err(ConfigError::UnsupportedFeature {
                        feature: "protocols",
                        capability: "sse",
                        path: "/kind".to_string(),
                    });
                }
                _ => {}
            }
        }

        if value.get("grpc").is_some_and(|v| !v.is_null()) {
            return Err(ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability: "grpc",
                path: "/grpc".to_string(),
            });
        }

        if let Some(setup) = value.get("setup").and_then(Value::as_array) {
            for (idx, step) in setup.iter().enumerate() {
                check_value_step_protocol_features(step, &format!("/setup/{idx}"))?;
            }
        }
        if let Some(teardown) = value.get("teardown").and_then(Value::as_array) {
            for (idx, step) in teardown.iter().enumerate() {
                check_value_step_protocol_features(step, &format!("/teardown/{idx}"))?;
            }
        }
        if let Some(auth_step) = value
            .get("auth")
            .and_then(|a| a.get("step"))
            .filter(|v| !v.is_null())
        {
            check_value_step_protocol_features(auth_step, "/auth/step")?;
        }
        if let Some(scenarios) = value.get("scenarios").and_then(Value::as_array) {
            for (s_idx, scenario) in scenarios.iter().enumerate() {
                if let Some(steps) = scenario.get("steps").and_then(Value::as_array) {
                    for (st_idx, step) in steps.iter().enumerate() {
                        check_value_step_protocol_features(
                            step,
                            &format!("/scenarios/{s_idx}/steps/{st_idx}"),
                        )?;
                    }
                }
            }
        }
    }

    if !compiled.http3 && value.get("kind").and_then(Value::as_str) == Some("http3") {
        return Err(ConfigError::UnsupportedFeature {
            feature: "http3",
            capability: "http3",
            path: "/kind".to_string(),
        });
    }
    if !compiled.http3
        && let Some(scenarios) = value.get("scenarios").and_then(Value::as_array)
    {
        for (s_idx, scenario) in scenarios.iter().enumerate() {
            let steps = scenario.get("steps").and_then(Value::as_array);
            for (st_idx, step) in steps.into_iter().flatten().enumerate() {
                if step.get("protocol").and_then(Value::as_str) == Some("http3") {
                    return Err(ConfigError::UnsupportedFeature {
                        feature: "http3",
                        capability: "http3",
                        path: format!("/scenarios/{s_idx}/steps/{st_idx}/protocol"),
                    });
                }
            }
        }
    }

    if !compiled.telemetry
        && let Some(tel) = value.get("telemetry").filter(|v| !v.is_null())
    {
        let (capability, path) = if tel
            .get("prometheus_remote_write")
            .is_some_and(|v| !v.is_null())
        {
            (
                "prometheus_remote_write",
                "/telemetry/prometheus_remote_write",
            )
        } else if tel.get("otlp").is_some_and(|v| !v.is_null()) {
            ("otlp", "/telemetry/otlp")
        } else if tel.get("metrics_server").is_some_and(|v| !v.is_null()) {
            ("metrics_server", "/telemetry/metrics_server")
        } else {
            ("telemetry", "/telemetry")
        };
        return Err(ConfigError::UnsupportedFeature {
            feature: "telemetry",
            capability,
            path: path.to_string(),
        });
    }

    if !compiled.scripting || !compiled.wasm_hooks {
        for (path, hooks) in value_hooks_blocks(value) {
            let (needs_rhai, wasm_key) = classify_hooks_value(hooks);
            if !compiled.scripting && needs_rhai {
                return Err(ConfigError::UnsupportedFeature {
                    feature: "scripting",
                    capability: "hooks",
                    path,
                });
            }
            if !compiled.wasm_hooks
                && let Some(suffix) = wasm_key
            {
                return Err(ConfigError::UnsupportedFeature {
                    feature: "wasm-hooks",
                    capability: "wasm_hooks",
                    path: format!("{path}{suffix}"),
                });
            }
        }
    }

    if !compiled.object_store
        && let Some(feeders) = value.get("feeders").and_then(Value::as_object)
    {
        let mut names: Vec<&String> = feeders.keys().collect();
        names.sort();
        for name in names {
            let Some(cfg) = feeders.get(name) else {
                continue;
            };
            if cfg
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(crate::feeders::is_remote_uri)
            {
                return Err(ConfigError::UnsupportedFeature {
                    feature: "object-store",
                    capability: "object_store",
                    path: format!("/feeders/{}/path", escape_json_pointer(name)),
                });
            }
            if cfg.get("object_store").is_some_and(|v| !v.is_null()) {
                return Err(ConfigError::UnsupportedFeature {
                    feature: "object-store",
                    capability: "object_store",
                    path: format!("/feeders/{}/object_store", escape_json_pointer(name)),
                });
            }
        }
    }

    Ok(())
}

/// Every non-null raw `hooks` value with its JSON pointer, in document order.
fn value_hooks_blocks(value: &Value) -> Vec<(String, &Value)> {
    let mut out = Vec::new();
    fn non_null(v: Option<&Value>) -> Option<&Value> {
        v.filter(|v| !v.is_null())
    }
    if let Some(h) = non_null(value.get("hooks")) {
        out.push(("/hooks".to_string(), h));
    }
    for section in ["setup", "teardown"] {
        if let Some(steps) = value.get(section).and_then(Value::as_array) {
            for (idx, step) in steps.iter().enumerate() {
                if let Some(h) = non_null(step.get("hooks")) {
                    out.push((format!("/{section}/{idx}/hooks"), h));
                }
            }
        }
    }
    if let Some(h) = non_null(
        value
            .get("auth")
            .and_then(|a| a.get("step"))
            .and_then(|s| s.get("hooks")),
    ) {
        out.push(("/auth/step/hooks".to_string(), h));
    }
    if let Some(scenarios) = value.get("scenarios").and_then(Value::as_array) {
        for (s_idx, scenario) in scenarios.iter().enumerate() {
            if let Some(steps) = scenario.get("steps").and_then(Value::as_array) {
                for (st_idx, step) in steps.iter().enumerate() {
                    if let Some(h) = non_null(step.get("hooks")) {
                        out.push((format!("/scenarios/{s_idx}/steps/{st_idx}/hooks"), h));
                    }
                }
            }
        }
    }
    out
}

/// Structurally classify a raw `hooks` block: `(needs_rhai, first_wasm_key_suffix)`.
///
/// A bare string or `{script|path}` value is Rhai; `{wasm_path|wasm_inline}` is WASM. A block
/// without any WASM value keeps the historical `scripting` requirement.
fn classify_hooks_value(hooks: &Value) -> (bool, Option<String>) {
    let mut has_rhai = false;
    let mut wasm_key = None;
    for field in ["before_request", "after_response"] {
        let Some(v) = hooks.get(field).filter(|v| !v.is_null()) else {
            continue;
        };
        match v {
            Value::Object(map) => {
                if map.contains_key("script") || map.contains_key("path") {
                    has_rhai = true;
                }
                for key in ["wasm_path", "wasm_inline"] {
                    if map.contains_key(key) && wasm_key.is_none() {
                        wasm_key = Some(format!("/{field}/{key}"));
                    }
                }
            }
            _ => has_rhai = true,
        }
    }
    (has_rhai || wasm_key.is_none(), wasm_key)
}

fn check_value_step_protocol_features(step: &Value, step_path: &str) -> Result<(), ConfigError> {
    if step.get("grpc").is_some_and(|v| !v.is_null()) {
        return Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "grpc",
            path: format!("{step_path}/grpc"),
        });
    }
    if step.get("ws").is_some_and(|v| !v.is_null()) {
        return Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "ws",
            path: format!("{step_path}/ws"),
        });
    }
    if step.get("sse").is_some_and(|v| !v.is_null()) {
        return Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "sse",
            path: format!("{step_path}/sse"),
        });
    }
    Ok(())
}

fn normalize_unresolved_placeholders_for_semantics(value: &mut Value) {
    normalize_placeholders_at(value, "");
}

fn normalize_placeholders_at(node: &mut Value, pointer: &str) {
    match node {
        Value::String(s) if s.contains("${") => {
            if let Some(replacement) = placeholder_replacement_for_pointer(pointer) {
                *node = replacement;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                normalize_placeholders_at(item, &child_ptr);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let child_ptr = format!("{pointer}/{}", escape_json_pointer(k));
                normalize_placeholders_at(v, &child_ptr);
            }
        }
        _ => {}
    }
}

fn step_subpath<'a>(segs: &'a [&'a str]) -> Option<&'a [&'a str]> {
    match segs {
        ["scenarios", _, "steps", _, rest @ ..]
        | ["setup", _, rest @ ..]
        | ["teardown", _, rest @ ..]
        | ["auth", "step", rest @ ..] => Some(rest),
        _ => None,
    }
}

fn placeholder_replacement_for_pointer(pointer: &str) -> Option<Value> {
    let segs: Vec<&str> = pointer.split('/').skip(1).collect();

    if let Some(step_rest) = step_subpath(segs.as_slice()) {
        return match step_rest {
            ["hooks", "max_operations"] => Some(Value::Number(1u64.into())),
            ["grpc", "calls_per_connection" | "max_messages"] => Some(Value::Number(1u64.into())),
            ["ws", "frames" | "max_events"] => Some(Value::Number(1u64.into())),
            ["sse", "max_events"] => Some(Value::Number(usize::MAX.into())),
            ["sse", "collect_events"] => Some(Value::Bool(true)),
            ["sse", "llm", "max_tokens"] => Some(Value::Number(1u64.into())),
            ["sse", "llm", "temperature"] => Number::from_f64(0.0).map(Value::Number),
            [
                "sse",
                "agentic_loop",
                "max_turns" | "max_tool_calls_per_turn",
            ] => Some(Value::Number(1u64.into())),
            ["sse", "agentic_loop", "max_context_tokens"] => {
                Some(Value::Number(MAX_AGENTIC_CONTEXT_TOKENS.into()))
            }
            [
                "sse",
                "agentic_loop",
                "max_tool_argument_bytes" | "max_tool_result_bytes",
            ] => Some(Value::Number(MAX_TOOL_PAYLOAD_BYTES.into())),
            ["sse", "agentic_loop", "tool_handlers", _, "mock", "seed"] => {
                Some(Value::Number(0u64.into()))
            }
            [
                "sse",
                "agentic_loop",
                "tool_handlers",
                _,
                "mock",
                "is_error",
            ] => Some(Value::Bool(false)),
            ["sse", "agentic_loop", "tool_handlers", _, "mock", "latency"] => {
                Some(Value::String("0ms".to_string()))
            }
            [
                "sse",
                "agentic_loop",
                "tool_handlers",
                _,
                "http" | "grpc" | "mcp",
                "timeout",
            ] => Some(Value::String("1s".to_string())),
            ["checks", _, "graphql_no_errors"] => Some(Value::Bool(true)),
            ["checks", _, "grpc_status"] => Some(Value::Number(0u64.into())),
            [
                "checks",
                _,
                "min_events" | "min_messages" | "min_len" | "min_matches",
            ] => Some(Value::Number(0u64.into())),
            [
                "checks",
                _,
                "max_events" | "max_messages" | "max_len" | "max_matches",
            ] => Some(Value::Number(usize::MAX.into())),
            _ => None,
        };
    }

    match segs.as_slice() {
        ["safety", "max_rps" | "max_in_flight"] => Some(Value::Number(1u64.into())),
        ["safety", "abort_on", "error_rate"] => Number::from_f64(0.5).map(Value::Number),
        ["safety", "abort_on", "min_samples"] => Some(Value::Number(1u64.into())),
        // M6 cost fields (review round 2): coerced to numbers by `env::coercion_kind_for_pointer`.
        ["safety", "max_estimated_cost_usd"] => Number::from_f64(1.0).map(Value::Number),
        [
            "pricing",
            _,
            "input_per_1m" | "output_per_1m" | "cached_per_1m" | "reasoning_per_1m",
        ] => Number::from_f64(0.0).map(Value::Number),
        ["grpc", "reflection"] => Some(Value::Bool(true)),
        ["hooks", "max_operations"] => Some(Value::Number(1u64.into())),
        [
            "phases",
            _,
            "rate" | "start_rate" | "end_rate" | "vus" | "start_vus" | "end_vus" | "max_in_flight",
        ] => Some(Value::Number(1u64.into())),
        ["phases", _, "record_metrics"] => Some(Value::Bool(true)),
        ["scenarios", _, "weight"] => Some(Value::Number(1u64.into())),
        ["scenarios", _, "retry_on", "max_retries"] => Some(Value::Number(1u64.into())),
        ["replay", "speed"] => Number::from_f64(1.0).map(Value::Number),
        [
            "replay",
            "allow_mutations" | "preserve_auth" | "replay_recorded_hosts",
        ] => Some(Value::Bool(false)),
        _ => None,
    }
}

/// Run feature-gate checks and full semantic validation on a deserialized [`Spec`].
pub fn validate_spec(spec: &Spec) -> Result<(), ConfigError> {
    check_spec_features(spec)?;
    validate_spec_semantics(spec)
}

/// Run semantic validation on a deserialized [`Spec`] independent of compiled Cargo features.
pub fn validate_spec_semantics(spec: &Spec) -> Result<(), ConfigError> {
    validate_spec_semantics_inner(spec, false)
}

fn validate_spec_semantics_inner(
    spec: &Spec,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    if !(allow_unresolved_placeholders && spec.target.contains("${")) {
        validate_target_url(spec.kind, &spec.target, "/target")?;
    }

    for (name, feeder) in &spec.feeders {
        if let Some(os) = &feeder.object_store
            && let Err((field, message)) =
                os.validate_for_path(&feeder.path, allow_unresolved_placeholders)
        {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!(
                    "/feeders/{}/object_store{field}",
                    escape_json_pointer(name)
                ),
                message,
            });
        }
    }

    if spec.kind == SpecKind::Replay {
        if !spec.scenarios.is_empty() || !spec.phases.is_empty() {
            return Err(ConfigError::SemanticValidation {
                instance_path: if spec.scenarios.is_empty() {
                    "/phases".to_string()
                } else {
                    "/scenarios".to_string()
                },
                message: "kind 'replay' takes a 'replay' block, not 'phases' or 'scenarios'"
                    .to_string(),
            });
        }
    } else if spec.phases.is_empty() || spec.scenarios.is_empty() {
        return Err(ConfigError::SemanticValidation {
            instance_path: if spec.phases.is_empty() {
                "/phases".to_string()
            } else {
                "/scenarios".to_string()
            },
            message: format!(
                "kind '{}' requires at least one entry in 'phases' and 'scenarios'",
                spec_kind_name(spec.kind)
            ),
        });
    }

    if !(allow_unresolved_placeholders && spec.timeouts.connect.contains("${")) {
        spec.timeouts.connect_duration()?;
    }
    if !(allow_unresolved_placeholders && spec.timeouts.tls.contains("${")) {
        spec.timeouts.tls_duration()?;
    }
    if !(allow_unresolved_placeholders && spec.timeouts.request.contains("${")) {
        spec.timeouts.request_duration()?;
    }
    if !(allow_unresolved_placeholders && spec.timeouts.graceful_stop.contains("${")) {
        spec.timeouts.graceful_stop_duration()?;
    }

    if let Some(abort_on) = &spec.safety.abort_on {
        if !(0.0..=1.0).contains(&abort_on.error_rate) {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/safety/abort_on/error_rate".to_string(),
                message: "error_rate must be between 0.0 and 1.0".to_string(),
            });
        }
        if !(allow_unresolved_placeholders && abort_on.window.contains("${")) {
            let window = parse_duration(&abort_on.window, "/safety/abort_on/window")?;
            if window.is_zero() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/safety/abort_on/window".to_string(),
                    message: "abort_on.window must be greater than 0".to_string(),
                });
            }
        }
    }

    match (spec.kind, &spec.grpc) {
        (SpecKind::Grpc, None) => {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "kind 'grpc' requires top-level 'grpc' configuration".to_string(),
            });
        }
        (SpecKind::Mixed, None) if spec_has_grpc_steps(spec) => {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "kind 'mixed' with grpc steps requires top-level 'grpc' configuration"
                    .to_string(),
            });
        }
        (SpecKind::Mixed, Some(_))
            if !spec_has_grpc_steps(spec) && !spec_has_grpc_tool_handlers(spec) =>
        {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "'grpc' block requires at least one grpc step when kind is 'mixed'"
                    .to_string(),
            });
        }
        (kind, Some(grpc_cfg))
            if matches!(kind, SpecKind::Grpc | SpecKind::Mixed)
                || spec_has_grpc_tool_handlers(spec) =>
        {
            for (idx, p) in grpc_cfg.proto_files.iter().enumerate() {
                if p.trim().is_empty() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("/grpc/proto_files/{idx}"),
                        message: "grpc.proto_files entries must not be empty".to_string(),
                    });
                }
            }
            for (idx, inc) in grpc_cfg.include_paths.iter().enumerate() {
                if inc.trim().is_empty() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("/grpc/include_paths/{idx}"),
                        message: "grpc.include_paths entries must not be empty".to_string(),
                    });
                }
            }
            if let Some(desc) = &grpc_cfg.descriptor_set
                && desc.trim().is_empty()
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/grpc/descriptor_set".to_string(),
                    message: "grpc.descriptor_set must not be empty".to_string(),
                });
            }
            let has_descriptor = grpc_cfg
                .descriptor_set
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if grpc_cfg.proto_files.is_empty() && !has_descriptor && !grpc_cfg.reflection {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/grpc".to_string(),
                    message: "grpc configuration must specify non-empty 'proto_files', 'descriptor_set', or 'reflection: true'".to_string(),
                });
            }
        }
        (_, Some(_)) => {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "'grpc' block is only valid when kind is 'grpc' or 'mixed', or when an agentic_loop has gRPC tool_handlers".to_string(),
            });
        }
        (_, None) => {}
    }

    if let Some(tel) = &spec.telemetry {
        if !(allow_unresolved_placeholders && tel.region.contains("${"))
            && tel.region.trim().is_empty()
        {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/telemetry/region".to_string(),
                message: "telemetry.region must not be empty".to_string(),
            });
        }
        if let Some(rw) = &tel.prometheus_remote_write {
            if !(allow_unresolved_placeholders && rw.endpoint.contains("${")) {
                validate_http_url(&rw.endpoint, "/telemetry/prometheus_remote_write/endpoint")?;
            }
            if !(allow_unresolved_placeholders && rw.timeout.contains("${")) {
                let dur =
                    parse_duration(&rw.timeout, "/telemetry/prometheus_remote_write/timeout")?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: "/telemetry/prometheus_remote_write/timeout".to_string(),
                        message: "telemetry.prometheus_remote_write.timeout must be greater than 0"
                            .to_string(),
                    });
                }
            }
            if !(allow_unresolved_placeholders && rw.interval.contains("${")) {
                let dur =
                    parse_duration(&rw.interval, "/telemetry/prometheus_remote_write/interval")?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: "/telemetry/prometheus_remote_write/interval".to_string(),
                        message:
                            "telemetry.prometheus_remote_write.interval must be greater than 0"
                                .to_string(),
                    });
                }
            }
        }
        if let Some(otlp) = &tel.otlp {
            if !(allow_unresolved_placeholders && otlp.endpoint.contains("${")) {
                validate_http_url(&otlp.endpoint, "/telemetry/otlp/endpoint")?;
            }
            if !(allow_unresolved_placeholders && otlp.timeout.contains("${")) {
                let dur = parse_duration(&otlp.timeout, "/telemetry/otlp/timeout")?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: "/telemetry/otlp/timeout".to_string(),
                        message: "telemetry.otlp.timeout must be greater than 0".to_string(),
                    });
                }
            }
            if !(allow_unresolved_placeholders && otlp.interval.contains("${")) {
                let dur = parse_duration(&otlp.interval, "/telemetry/otlp/interval")?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: "/telemetry/otlp/interval".to_string(),
                        message: "telemetry.otlp.interval must be greater than 0".to_string(),
                    });
                }
            }
        }
        if let Some(ms) = &tel.metrics_server {
            if !(allow_unresolved_placeholders && ms.bind.contains("${"))
                && ms.bind.parse::<std::net::SocketAddr>().is_err()
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/metrics_server/bind".to_string(),
                    message: format!(
                        "invalid SocketAddr '{}' for telemetry.metrics_server.bind",
                        ms.bind
                    ),
                });
            }
            if let Some(tok) = &ms.auth_token
                && !(allow_unresolved_placeholders && tok.contains("${"))
                && tok.trim().is_empty()
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/metrics_server/auth_token".to_string(),
                    message: "telemetry.metrics_server.auth_token must not be empty".to_string(),
                });
            }
        }
    }

    if let Some(hooks) = &spec.hooks {
        lifecycle::validate_hooks(hooks, "/hooks")?;
    }

    lifecycle::validate_lifecycle_with_options(
        &spec.setup,
        &spec.teardown,
        spec.auth.as_ref(),
        allow_unresolved_placeholders,
    )?;

    for (idx, phase) in spec.phases.iter().enumerate() {
        if !(allow_unresolved_placeholders && phase.duration.contains("${")) {
            let dur = parse_duration(&phase.duration, &format!("/phases/{idx}/duration"))?;
            if dur.is_zero() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}/duration"),
                    message: "phase duration must be greater than 0".to_string(),
                });
            }
        }
        match phase.executor {
            ExecutorKind::ConstantArrivalRate if phase.rate.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "constant-arrival-rate phase requires 'rate'".to_string(),
                });
            }
            ExecutorKind::RampingArrivalRate
                if phase.start_rate.is_none() || phase.end_rate.is_none() =>
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "ramping-arrival-rate phase requires 'start_rate' and 'end_rate'"
                        .to_string(),
                });
            }
            ExecutorKind::ConstantVus if phase.vus.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "constant-vus phase requires 'vus'".to_string(),
                });
            }
            ExecutorKind::RampingVus if phase.start_vus.is_none() || phase.end_vus.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "ramping-vus phase requires 'start_vus' and 'end_vus'".to_string(),
                });
            }
            _ => {}
        }
    }

    for (s_idx, scenario) in spec.scenarios.iter().enumerate() {
        for (st_idx, step) in scenario.steps.iter().enumerate() {
            let path = format!("/scenarios/{s_idx}/steps/{st_idx}");
            lifecycle::validate_step_for_kind_with_options(
                spec.kind,
                step,
                &path,
                allow_unresolved_placeholders,
            )?;
            if let Some(feeder) = step.grpc.as_ref().and_then(|g| g.stream_feeder.as_ref())
                && !spec.feeders.contains_key(feeder)
                && !(allow_unresolved_placeholders && feeder.contains("${"))
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{path}/grpc/stream_feeder"),
                    message: format!("stream_feeder '{feeder}' is not declared in 'feeders'"),
                });
            }
            if spec.kind == SpecKind::Mixed {
                validate_mixed_step_target(spec, step, &path, allow_unresolved_placeholders)?;
            }
        }
    }

    if !spec.safety.allow_hosts.is_empty() {
        let allow_hosts_policy = crate::safety::SsrfPolicy {
            allow_hosts: spec.safety.allow_hosts.clone(),
            allow_loopback: Some(Vec::new()),
            allow_private_cidrs: true,
            allow_metadata: true,
            ..Default::default()
        };
        validate_step_targets_with_options(
            spec,
            &allow_hosts_policy,
            allow_unresolved_placeholders,
        )?;
    }

    validate_stream_feeder_references(spec)?;
    validate_prompt_dataset_references(spec)?;
    validate_tool_handler_grpc_config(spec)?;
    Ok(())
}

/// gRPC `tool_handlers` reuse the spec-level `grpc` descriptor configuration (maintainer
/// decision D9), so that block must exist and name a descriptor source.
fn validate_tool_handler_grpc_config(spec: &Spec) -> Result<(), ConfigError> {
    for (path, step) in scenario_steps(spec) {
        let Some(agentic) = step.sse.as_ref().and_then(|s| s.agentic_loop.as_ref()) else {
            continue;
        };
        for (name, handler) in &agentic.tool_handlers {
            if handler.grpc.is_none() {
                continue;
            }
            let has_source = spec.grpc.as_ref().is_some_and(|g| {
                g.reflection || g.descriptor_set.is_some() || !g.proto_files.is_empty()
            });
            if !has_source {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!(
                        "{path}/sse/agentic_loop/tool_handlers/{}/grpc",
                        escape_json_pointer(name)
                    ),
                    message: "gRPC tool handlers use the top-level 'grpc' block for descriptors: set grpc.proto_files, grpc.descriptor_set or grpc.reflection: true".to_string(),
                });
            }
        }
    }
    Ok(())
}

/// `sse.llm.prompt_dataset` must name a `feeders:` entry that is drawn once per iteration
/// (i.e. not a gRPC `stream_feeder`). SSE steps only exist in `scenarios`, so lifecycle steps
/// (HTTP-only) never reach here.
fn validate_prompt_dataset_references(spec: &Spec) -> Result<(), ConfigError> {
    let dataset_of = |step: &StepConfig| {
        step.sse
            .as_ref()
            .and_then(|s| s.llm.as_ref())
            .and_then(|l| l.prompt_dataset.clone())
    };
    for (path, step) in scenario_steps(spec) {
        let Some(name) = dataset_of(step) else {
            continue;
        };
        let instance_path = format!("{path}/sse/llm/prompt_dataset");
        if !spec.feeders.contains_key(&name) {
            return Err(ConfigError::SemanticValidation {
                instance_path,
                message: format!(
                    "sse.llm.prompt_dataset '{name}' does not name an entry in 'feeders'"
                ),
            });
        }
        let is_stream_feeder = scenario_steps(spec).any(|(_, st)| {
            st.grpc.as_ref().and_then(|g| g.stream_feeder.as_deref()) == Some(name.as_str())
        });
        if is_stream_feeder {
            return Err(ConfigError::SemanticValidation {
                instance_path,
                message: format!(
                    "feeder '{name}' is a grpc.stream_feeder and cannot be a prompt_dataset"
                ),
            });
        }
    }
    Ok(())
}

/// A feeder named as a `stream_feeder` is drawn per message by that step, so its columns exist
/// only inside that step's `grpc.json` template.
fn validate_stream_feeder_references(spec: &Spec) -> Result<(), ConfigError> {
    let stream_feeders: Vec<&str> = scenario_steps(spec)
        .filter_map(|(_, st)| st.grpc.as_ref()?.stream_feeder.as_deref())
        .collect();
    if stream_feeders.is_empty() {
        return Ok(());
    }
    let lifecycle = spec
        .setup
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("/setup/{i}"), s))
        .chain(
            spec.teardown
                .iter()
                .enumerate()
                .map(|(i, s)| (format!("/teardown/{i}"), s)),
        )
        .chain(
            spec.auth
                .iter()
                .filter_map(|a| a.step.as_ref())
                .map(|st| ("/auth/step".to_string(), st)),
        );
    for (path, step) in scenario_steps(spec).chain(lifecycle) {
        let mut visible = step.clone();
        if let Some(grpc) = visible.grpc.as_mut()
            && grpc.stream_feeder.is_some()
        {
            grpc.json = None;
        }
        let text = serde_json::to_string(&visible).unwrap_or_default();
        for feeder in &stream_feeders {
            let used = text.match_indices("{{").any(|(at, _)| {
                text[at + 2..]
                    .trim_start()
                    .strip_prefix(feeder)
                    .is_some_and(|rest| rest.starts_with('.'))
            });
            if used {
                return Err(ConfigError::SemanticValidation {
                    instance_path: path,
                    message: format!(
                        "feeder '{feeder}' is a grpc.stream_feeder; its columns are only available in that step's grpc.json"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_mixed_step_target(
    spec: &Spec,
    step: &StepConfig,
    path: &str,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    let step_kind = step.resolve_kind(spec.kind, path)?;
    let target = step.effective_target(spec.kind, step_kind, &spec.target);
    if allow_unresolved_placeholders && target.contains("${") {
        return Ok(());
    }
    let instance_path = if step.target.is_some() {
        format!("{path}/target")
    } else {
        "/target".to_string()
    };
    validate_target_url(step_kind, &target, &instance_path)?;
    if step.target.is_some() && !spec.safety.allow_hosts.is_empty() {
        let policy = crate::safety::SsrfPolicy {
            allow_hosts: spec.safety.allow_hosts.clone(),
            ..Default::default()
        };
        if let Some(host) = url::Url::parse(&target)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
        {
            policy
                .validate_host(&host)
                .map_err(|e| ConfigError::SemanticValidation {
                    instance_path,
                    message: e.to_string(),
                })?;
        }
    }
    Ok(())
}

/// Extract and validate the top-level `replay:` block of a validated spec document.
///
/// `Spec` deliberately carries no `replay` field (the block is read from the validated JSON
/// document, `ValidatedSpec::document.value`, which already has `${ENV_VAR}` placeholders
/// resolved). Returns `Ok(None)` when the block is absent.
pub fn replay_config_from_value(document: &Value) -> Result<Option<ReplayConfig>, ConfigError> {
    let Some(raw) = document.get("replay") else {
        return Ok(None);
    };
    let cfg: ReplayConfig = serde_json::from_value(raw.clone())
        .map_err(|e| ConfigError::Deserialization(format!("replay block: {e}")))?;
    cfg.validate()?;
    Ok(Some(cfg))
}

fn spec_kind_name(kind: SpecKind) -> &'static str {
    match kind {
        SpecKind::Http => "http",
        SpecKind::Grpc => "grpc",
        SpecKind::Ws => "ws",
        SpecKind::Sse => "sse",
        SpecKind::Http3 => "http3",
        SpecKind::Mixed => "mixed",
        SpecKind::Replay => "replay",
        SpecKind::Llm => "llm",
    }
}

fn validate_target_url(
    kind: SpecKind,
    target: &str,
    instance_path: &str,
) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(target).map_err(|err| ConfigError::SemanticValidation {
        instance_path: instance_path.to_string(),
        message: format!("invalid target URL '{target}': {err}"),
    })?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("target URL '{target}' must include a host"),
        });
    }
    let scheme = parsed.scheme();
    let allowed = match kind {
        SpecKind::Http | SpecKind::Sse | SpecKind::Llm | SpecKind::Mixed | SpecKind::Replay => {
            matches!(scheme, "http" | "https")
        }
        SpecKind::Http3 => scheme == "https",
        SpecKind::Ws => matches!(scheme, "ws" | "wss"),
        SpecKind::Grpc => matches!(scheme, "http" | "https" | "grpc" | "grpcs"),
    };
    if !allowed {
        let expected = match kind {
            SpecKind::Http | SpecKind::Sse | SpecKind::Llm | SpecKind::Mixed | SpecKind::Replay => {
                "'http' or 'https'"
            }
            SpecKind::Http3 => "'https'",
            SpecKind::Ws => "'ws' or 'wss'",
            SpecKind::Grpc => "'http', 'https', 'grpc', or 'grpcs'",
        };
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!(
                "unsupported target URL scheme '{scheme}' for kind '{}'; expected {expected}",
                spec_kind_name(kind)
            ),
        });
    }
    Ok(())
}

fn validate_http_url(raw: &str, instance_path: &str) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(raw).map_err(|err| ConfigError::SemanticValidation {
        instance_path: instance_path.to_string(),
        message: format!("invalid URL '{raw}': {err}"),
    })?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("URL '{raw}' must include a host"),
        });
    }
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!(
                "unsupported URL scheme '{}' at [{instance_path}]; expected 'http' or 'https'",
                parsed.scheme()
            ),
        });
    }
    Ok(())
}

fn span_of(node: &MarkedYaml<'_>) -> SourceSpan {
    SourceSpan {
        line: node.span.start.line(),
        col: node.span.start.col() + 1,
    }
}

fn escape_json_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn scalar_to_json(scalar: &Scalar<'_>, span: SourceSpan) -> Result<Value, ConfigError> {
    match scalar {
        Scalar::Null => Ok(Value::Null),
        Scalar::Boolean(b) => Ok(Value::Bool(*b)),
        Scalar::Integer(i) => Ok(Value::Number((*i).into())),
        Scalar::FloatingPoint(f) => Number::from_f64(f.into_inner()).map(Value::Number).ok_or(
            ConfigError::UnsupportedYaml {
                span,
                detail: "non-finite floating point value (NaN/Inf)",
            },
        ),
        Scalar::String(s) => Ok(Value::String(s.to_string())),
    }
}

fn key_to_string(key: &MarkedYaml<'_>) -> Result<String, ConfigError> {
    let span = span_of(key);
    match &key.data {
        YamlData::Value(Scalar::String(s)) => Ok(s.to_string()),
        YamlData::Value(Scalar::Integer(i)) => Ok(i.to_string()),
        YamlData::Value(Scalar::Boolean(b)) => Ok(b.to_string()),
        _ => Err(ConfigError::UnsupportedYaml {
            span,
            detail: "mapping keys must be strings, integers, or booleans",
        }),
    }
}

fn marked_to_json(
    node: &MarkedYaml<'_>,
    pointer: &str,
    depth: usize,
    node_count: &mut usize,
    spans: &mut HashMap<String, SourceSpan>,
) -> Result<Value, ConfigError> {
    if depth > MAX_YAML_DEPTH {
        return Err(ConfigError::MaxDepthExceeded {
            max_depth: MAX_YAML_DEPTH,
        });
    }
    *node_count += 1;
    if *node_count > MAX_YAML_NODES {
        return Err(ConfigError::MaxNodesExceeded {
            max_nodes: MAX_YAML_NODES,
        });
    }

    let span = span_of(node);
    spans.insert(pointer.to_string(), span);

    match &node.data {
        YamlData::Value(scalar) => scalar_to_json(scalar, span),
        YamlData::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                out.push(marked_to_json(
                    item,
                    &child_ptr,
                    depth + 1,
                    node_count,
                    spans,
                )?);
            }
            Ok(Value::Array(out))
        }
        YamlData::Mapping(entries) => {
            let mut map = Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key_str = key_to_string(k)?;
                if map.contains_key(&key_str) {
                    return Err(ConfigError::UnsupportedYaml {
                        span: span_of(k),
                        detail: "duplicate mapping key",
                    });
                }
                let child_ptr = format!("{pointer}/{}", escape_json_pointer(&key_str));
                let val = marked_to_json(v, &child_ptr, depth + 1, node_count, spans)?;
                map.insert(key_str, val);
            }
            Ok(Value::Object(map))
        }
        YamlData::Tagged(_, inner) => marked_to_json(inner, pointer, depth + 1, node_count, spans),
        YamlData::Representation(raw, _, _) => Ok(Value::String(raw.to_string())),
        YamlData::Alias(_) => Err(ConfigError::UnsupportedYaml {
            span,
            detail: "unresolved YAML alias",
        }),
        YamlData::BadValue => Err(ConfigError::UnsupportedYaml {
            span,
            detail: "invalid YAML scalar value",
        }),
    }
}

#[cfg(test)]
mod agentic_loop_tests;
#[cfg(test)]
mod auth_tests;
#[cfg(test)]
mod grpc_streaming_tests;
#[cfg(test)]
mod llm_request_tests;
#[cfg(test)]
mod llm_tests;
#[cfg(test)]
mod mixed_tests;
#[cfg(test)]
mod tool_handler_tests;
#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SPEC: &str = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "warmup"
    executor: "constant-arrival-rate"
    rate: 50
    duration: "15s"
    max_in_flight: 100
    record_metrics: false
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        checks:
          - status: 200
"#;

    #[test]
    fn valid_spec_passes_with_spans() {
        let doc = validate_str(VALID_SPEC).expect("valid spec should pass");
        assert_eq!(doc.value["version"], "1");
        assert!(doc.spans.contains_key("/phases/0/rate"));
    }

    #[test]
    fn yaml_12_fidelity_0777_and_yes_string() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: yes
    executor: "constant-arrival-rate"
    rate: 0777
    duration: "15s"
    max_in_flight: 100
    record_metrics: false
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
        let doc =
            validate_str(yaml).expect("0777 and unquoted yes in string field are valid YAML 1.2");
        assert_eq!(doc.value["phases"][0]["name"], "yes");
        assert_eq!(doc.value["phases"][0]["rate"], 777);
    }

    #[test]
    fn unquoted_yes_in_boolean_field_fails_with_line_col() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "warmup"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "15s"
    record_metrics: yes
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
        let err = validate_str(yaml).expect_err("yes in boolean field must fail schema validation");
        match err {
            ConfigError::SchemaValidation(violations) => {
                assert_eq!(violations[0].instance_path, "/phases/0/record_metrics");
                let span = violations[0].span.expect("span must be recorded");
                assert_eq!(span.line, 10);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn env_placeholder_in_numeric_field_passes_schema() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "peak"
    executor: "constant-arrival-rate"
    rate: "${TARGET_RPS}"
    duration: "30s"
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
        validate_str(yaml).expect("${TARGET_RPS} should be accepted by intOrEnv oneOf");
    }

    #[test]
    fn alias_bomb_and_excessive_depth_rejected() {
        let mut bomb = String::from(
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://a.test\"\nx: &a [1,1,1,1,1,1,1,1]\n",
        );
        for i in 0..8 {
            let prev = if i == 0 {
                "a".to_string()
            } else {
                format!("b{}", i - 1)
            };
            bomb.push_str(&format!(
                "b{i}: &b{i} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"
            ));
        }
        let err = validate_str(&bomb).expect_err("alias bomb must be rejected");
        assert!(
            matches!(
                err,
                ConfigError::MaxNodesExceeded { .. }
                    | ConfigError::UnsupportedYaml { .. }
                    | ConfigError::YamlParse(_)
            ),
            "unexpected error for alias bomb: {err:?}"
        );

        let mut deep = String::from("a:\n");
        for i in 1..=70 {
            deep.push_str(&"  ".repeat(i));
            deep.push_str("a:\n");
        }
        deep.push_str(&"  ".repeat(71));
        deep.push_str("1\n");
        let depth_err = validate_str(&deep).expect_err("excessive depth must be rejected");
        assert!(matches!(depth_err, ConfigError::MaxDepthExceeded { .. }));
    }

    #[test]
    fn env_scalar_coercion_and_allow_unresolved_flag() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
safety:
  abort_on:
    error_rate: "${MAX_ERR_RATE}"
    window: "${ABORT_WINDOW}"
    min_samples: "${MIN_SAMPLES}"
phases:
  - name: "peak"
    executor: "constant-arrival-rate"
    rate: "${TARGET_RPS}"
    duration: "${PHASE_DURATION}"
    record_metrics: "${RECORD_METRICS}"
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        headers:
          Authorization: "Bearer ${API_TOKEN}"
"#;

        // Missing env vars fail when allow_unresolved_env is false.
        let empty_env: HashMap<String, String> = HashMap::new();
        let err = validate_str_with_env(yaml, &empty_env, EnvOptions::default())
            .expect_err("missing env vars must fail");
        assert!(matches!(err, ConfigError::EnvResolution(_)));

        // Unresolved env vars pass when allow_unresolved_env is true.
        let unresolved_ok = validate_str_with_env(
            yaml,
            &empty_env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("allow_unresolved_env should succeed");
        assert!(unresolved_ok.has_unresolved_env);
        assert!(unresolved_ok.spec.is_none());

        // Full env map coerces integer, float, boolean, duration, and interpolates strings.
        let env = HashMap::from([
            ("MAX_ERR_RATE".to_string(), "0.05".to_string()),
            ("ABORT_WINDOW".to_string(), "10s".to_string()),
            ("MIN_SAMPLES".to_string(), "25".to_string()),
            ("TARGET_RPS".to_string(), "250".to_string()),
            ("PHASE_DURATION".to_string(), "30s".to_string()),
            ("RECORD_METRICS".to_string(), "false".to_string()),
            ("API_TOKEN".to_string(), "super-secret-token".to_string()),
        ]);

        let validated = validate_str_with_env(yaml, &env, EnvOptions::default())
            .expect("coerced spec should pass");
        assert!(!validated.has_unresolved_env);
        assert_eq!(validated.document.value["phases"][0]["rate"], 250);
        assert_eq!(
            validated.document.value["phases"][0]["record_metrics"],
            false
        );

        let spec = validated.spec.expect("typed Spec must be populated");
        assert_eq!(spec.phases[0].rate, Some(250));
        assert!(!spec.phases[0].record_metrics);
        assert_eq!(
            spec.scenarios[0].steps[0]
                .headers
                .get("Authorization")
                .map(String::as_str),
            Some("Bearer super-secret-token")
        );
        let abort_on = spec.safety.abort_on.expect("abort_on present");
        assert!((abort_on.error_rate - 0.05).abs() < f64::EPSILON);
        assert_eq!(abort_on.min_samples, Some(25));
    }

    #[test]
    fn post_coercion_errors_never_echo_resolved_secret_values() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "peak"
    executor: "constant-arrival-rate"
    rate: "${TARGET_RPS}"
    duration: "30s"
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        headers:
          Authorization: "Bearer ${SECRET_TOKEN}"
"#;
        // Negative integer coerces to -5, then fails post-coercion schema minimum: 0.
        let env_neg = HashMap::from([
            ("TARGET_RPS".to_string(), "-5".to_string()),
            ("SECRET_TOKEN".to_string(), "secret-xyz-987".to_string()),
        ]);
        let err = validate_str_with_env(yaml, &env_neg, EnvOptions::default())
            .expect_err("negative coerced rate must fail schema re-validation");
        let rendered = format!("{err:?}");
        assert!(!rendered.contains("secret-xyz-987"));

        // Non-numeric string fails coercion without echoing the raw value.
        let env_bad = HashMap::from([
            ("TARGET_RPS".to_string(), "secret-bad-value-42".to_string()),
            ("SECRET_TOKEN".to_string(), "secret-xyz-987".to_string()),
        ]);
        let err2 = validate_str_with_env(yaml, &env_bad, EnvOptions::default())
            .expect_err("non-integer env var must fail coercion");
        let rendered2 = format!("{err2:?}");
        assert!(!rendered2.contains("secret-bad-value-42"));
    }

    #[test]
    fn jsonpath_rfc9535_min_len_and_min_matches_semantics() {
        let empty_items = serde_json::json!({"items": []});
        let populated_items = serde_json::json!({"items": [{"id": 1}, {"id": 2}]});

        // Singular query with min_len: 1 fails on empty array, passes on non-empty array.
        let len_check = CheckConfig {
            jsonpath: Some("$.items".to_string()),
            min_len: Some(1),
            ..Default::default()
        };
        assert!(matches!(
            evaluate_check(&len_check, None, Some(&empty_items)),
            Err(CheckFailure::LengthTooShort {
                min: 1,
                actual: 0,
                ..
            })
        ));
        assert!(evaluate_check(&len_check, None, Some(&populated_items)).is_ok());

        // Wildcard query with min_matches / max_matches evaluates NodeList cardinality.
        let matches_check = CheckConfig {
            jsonpath: Some("$.items[*]".to_string()),
            min_matches: Some(1),
            max_matches: Some(2),
            ..Default::default()
        };
        assert!(matches!(
            evaluate_check(&matches_check, None, Some(&empty_items)),
            Err(CheckFailure::TooFewMatches {
                min: 1,
                actual: 0,
                ..
            })
        ));
        assert!(evaluate_check(&matches_check, None, Some(&populated_items)).is_ok());

        // String and Object length checks.
        let payload =
            serde_json::json!({"name": "loadbench", "meta": {"a": 1, "b": 2}, "count": 5});
        let str_check = CheckConfig {
            jsonpath: Some("$.name".to_string()),
            min_len: Some(4),
            max_len: Some(12),
            ..Default::default()
        };
        assert!(evaluate_check(&str_check, None, Some(&payload)).is_ok());

        let obj_check = CheckConfig {
            jsonpath: Some("$.meta".to_string()),
            min_len: Some(2),
            max_len: Some(2),
            ..Default::default()
        };
        assert!(evaluate_check(&obj_check, None, Some(&payload)).is_ok());

        // Number has no length -> UnsupportedLengthType.
        let num_check = CheckConfig {
            jsonpath: Some("$.count".to_string()),
            min_len: Some(1),
            ..Default::default()
        };
        assert!(matches!(
            evaluate_check(&num_check, None, Some(&payload)),
            Err(CheckFailure::UnsupportedLengthType { kind: "number", .. })
        ));
    }

    #[test]
    fn setup_teardown_and_auth_refresh_deserialize_and_validate_offline() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
timeouts:
  connect: "5s"
  tls: "5s"
  request: "30s"
  graceful_stop: "10s"
safety:
  allow_hosts: ["staging-api.example.com"]
  max_rps: 5000
  max_in_flight: 2000
setup:
  - post: "/v1/admin/seed"
    headers:
      Authorization: "Bearer ${ADMIN_SEED_TOKEN}"
    extract:
      tenant_id: { path: "$.tenant_id", secret: false }
teardown:
  - delete: "/v1/admin/seed/{{setup.tenant_id}}"
    headers:
      Authorization: "Bearer ${ADMIN_SEED_TOKEN}"
auth:
  refresh_interval: "10m"
  step:
    post: "/v1/auth/service-token"
    json:
      client_secret: "${SERVICE_CLIENT_SECRET}"
    extract:
      service_jwt: { path: "$.access_token", secret: true }
feeders:
  users:
    path: "./data/users.csv"
    mode: "unique"
    on_exhausted: "stop"
    sensitive_columns: ["password"]
phases:
  - name: "peak"
    executor: "ramping-arrival-rate"
    start_rate: 100
    end_rate: 1000
    duration: "2m"
    max_in_flight: 1500
scenarios:
  - name: "checkout"
    weight: 70
    on_extract_failure: "abort_iteration"
    retry_on:
      statuses: [429, 503]
      max_retries: 2
      backoff: "exponential"
    steps:
      - name: "get_cart"
        get: "/v1/cart"
        extract:
          cart_id: "$.cart.id"
        checks:
          - status: 200
          - jsonpath: "$.items"
            min_len: 1
"#;
        let env = HashMap::from([
            ("ADMIN_SEED_TOKEN".to_string(), "seed-tok".to_string()),
            ("SERVICE_CLIENT_SECRET".to_string(), "svc-sec".to_string()),
        ]);

        let validated = validate_str_with_env(yaml, &env, EnvOptions::default())
            .expect("setup/teardown/auth spec must validate offline");
        let spec = validated.spec.expect("Spec must deserialize");
        assert_eq!(spec.setup.len(), 1);
        assert_eq!(spec.teardown.len(), 1);
        let auth = spec.auth.as_ref().expect("auth must be present");
        assert_eq!(
            auth.refresh_interval_duration().unwrap(),
            Some(std::time::Duration::from_secs(600))
        );
        assert!(auth.step.as_ref().unwrap().extract["service_jwt"].secret);
        assert!(!spec.scenarios[0].steps[0].extract["cart_id"].secret);
        assert_eq!(
            spec.scenarios[0].steps[0].extract["cart_id"].source,
            ExtractSource::JsonPath("$.cart.id".to_string())
        );
    }

    #[test]
    fn over_cap_label_cardinality_fails_validation() {
        let err = validate_str_with_options(VALID_SPEC, false, 4)
            .expect_err("cardinality 6 > cap 4 must fail");
        assert!(matches!(
            err,
            ConfigError::LabelCardinality(crate::metrics::CardinalityError {
                estimated: 6,
                max: 4
            })
        ));
    }

    #[test]
    fn v04_backwards_compatibility_and_default_values() {
        let empty_env: HashMap<String, String> = HashMap::new();
        let validated = validate_str_with_env(VALID_SPEC, &empty_env, EnvOptions::default())
            .expect("existing http v1 spec must continue validating");
        let spec = validated.spec.expect("Spec must materialize");
        assert_eq!(spec.kind, SpecKind::Http);
        assert!(spec.grpc.is_none());
        assert!(spec.telemetry.is_none());
        assert!(spec.hooks.is_none());
        let step = &spec.scenarios[0].steps[0];
        assert!(step.grpc.is_none());
        assert!(step.ws.is_none());
        assert!(step.sse.is_none());
        assert!(step.hooks.is_none());
        let check = &step.checks[0];
        assert!(check.grpc_status.is_none());
        assert!(check.min_events.is_none());
        assert!(check.max_events.is_none());

        let tel_default = TelemetryConfig::default();
        assert_eq!(tel_default.region, "local");
        assert!(tel_default.prometheus_remote_write.is_none());
        assert!(tel_default.otlp.is_none());
        assert!(tel_default.metrics_server.is_none());

        let metrics_srv_default = MetricsServerSpecConfig::default();
        assert_eq!(metrics_srv_default.bind, "127.0.0.1:9090");
        assert!(metrics_srv_default.auth_token.is_none());

        let sse_default = SseStepConfig::default();
        assert!(sse_default.collect_events);
    }

    #[test]
    fn v04_http_and_http3_with_telemetry_and_hooks_validate_end_to_end() {
        let yaml_http = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.example.com/api/v1/write"
    headers:
      Authorization: "Bearer ${PROM_TOKEN}"
      timeout: "header-value-not-a-duration"
    timeout: "${PROM_TIMEOUT}"
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    headers:
      x-otlp-key: "${OTLP_KEY}"
    interval: "${OTLP_INTERVAL}"
  metrics_server:
    auth_token: "${METRICS_TOKEN}"
hooks:
  max_operations: "${TOP_MAX_OPS}"
  before_request: "fn before_request(req) {}"
  after_response:
    path: "scripts/after.rhai"
phases:
  - name: "steady"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "10s"
scenarios:
  - name: "api"
    steps:
      - get: "/v1/items"
        hooks:
          max_operations: "${STEP_MAX_OPS}"
          before_request:
            script: "fn before_request(req) { req.set_header(\"x-step\", \"1\"); }"
          after_response: "fn after_response(res) {}"
        checks:
          - status: 200
"#;
        let env = HashMap::from([
            ("PROM_TOKEN".to_string(), "prom-secret".to_string()),
            ("PROM_TIMEOUT".to_string(), "15s".to_string()),
            ("OTLP_KEY".to_string(), "otlp-secret".to_string()),
            ("OTLP_INTERVAL".to_string(), "20s".to_string()),
            ("METRICS_TOKEN".to_string(), "metrics-secret".to_string()),
            ("TOP_MAX_OPS".to_string(), "4000".to_string()),
            ("STEP_MAX_OPS".to_string(), "2000".to_string()),
        ]);

        // Unconditional schema + env + semantic validation (independent of Cargo feature flags).
        let initial_http = validate_str(yaml_http).expect("http pre-coercion schema must pass");
        let resolved_http = env::resolve_and_coerce(
            &initial_http.value,
            &initial_http.spans,
            &env,
            EnvOptions::default(),
        )
        .expect("http env coercion must pass");
        validate_against_schema(
            &resolved_http.value,
            &initial_http.spans,
            &resolved_http.resolved_secrets,
        )
        .expect("http post-coercion schema must pass");
        let spec: Spec =
            serde_json::from_value(resolved_http.value).expect("Spec must deserialize");
        validate_spec_semantics(&spec).expect("http spec semantics must pass");
        let telemetry = spec.telemetry.as_ref().expect("telemetry present");
        assert_eq!(telemetry.region, "local");
        let rw = telemetry.prometheus_remote_write.as_ref().unwrap();
        assert_eq!(rw.timeout, "15s");
        assert_eq!(rw.interval, "10s");
        assert_eq!(
            rw.headers.get("timeout").map(String::as_str),
            Some("header-value-not-a-duration")
        );
        let otlp = telemetry.otlp.as_ref().unwrap();
        assert_eq!(otlp.timeout, "10s");
        assert_eq!(otlp.interval, "20s");
        let ms = telemetry.metrics_server.as_ref().unwrap();
        assert_eq!(ms.bind, "127.0.0.1:9090");
        assert_eq!(ms.auth_token.as_deref(), Some("metrics-secret"));

        let top_hooks = spec.hooks.as_ref().unwrap();
        assert_eq!(top_hooks.max_operations, Some(4000));
        assert_eq!(
            top_hooks.before_request,
            Some(RhaiScriptSource {
                script: Some("fn before_request(req) {}".to_string()),
                path: None,
                ..Default::default()
            })
        );
        assert_eq!(
            top_hooks.after_response,
            Some(RhaiScriptSource {
                script: None,
                path: Some("scripts/after.rhai".to_string()),
                ..Default::default()
            })
        );

        let step_hooks = spec.scenarios[0].steps[0].hooks.as_ref().unwrap();
        assert_eq!(step_hooks.max_operations, Some(2000));

        // Round-trip Spec through serde_json::Value and verify lossless equality.
        let serialized = serde_json::to_value(&spec).unwrap();
        let round_tripped: Spec = serde_json::from_value(serialized)
            .expect("round-tripped Spec must deserialize cleanly");
        assert_eq!(round_tripped, spec);

        #[cfg(all(feature = "telemetry", feature = "scripting"))]
        {
            let validated = validate_str_with_env(yaml_http, &env, EnvOptions::default())
                .expect("http spec with telemetry and hooks must validate when enabled");
            assert_eq!(validated.spec.unwrap(), spec);
        }

        #[cfg(not(feature = "telemetry"))]
        {
            let err = validate_str_with_env(yaml_http, &env, EnvOptions::default())
                .expect_err("telemetry disabled must fail fast");
            assert!(matches!(
                err,
                ConfigError::UnsupportedFeature {
                    feature: "telemetry",
                    capability: "prometheus_remote_write",
                    ref path,
                } if path == "/telemetry/prometheus_remote_write"
            ));
        }

        #[cfg(all(feature = "telemetry", not(feature = "scripting")))]
        {
            let err = validate_str_with_env(yaml_http, &env, EnvOptions::default())
                .expect_err("scripting disabled must fail fast");
            assert!(matches!(
                err,
                ConfigError::UnsupportedFeature {
                    feature: "scripting",
                    capability: "hooks",
                    ref path,
                } if path == "/hooks"
            ));
        }

        // HTTP/3 spec validates semantically unconditionally, and gates on http3/telemetry features.
        let yaml_http3 = r#"
version: "1"
kind: "http3"
target: "https://quic.example.com"
telemetry:
  region: "us-west-2"
  metrics_server:
    bind: "127.0.0.1:9191"
phases:
  - name: "quic"
    executor: "constant-vus"
    vus: 2
    duration: "5s"
scenarios:
  - name: "fetch"
    steps:
      - get: "/health"
        checks:
          - status: 200
"#;
        let initial_h3 = validate_str(yaml_http3).expect("http3 schema must pass");
        let h3_spec: Spec =
            serde_json::from_value(initial_h3.value).expect("http3 Spec must deserialize");
        validate_spec_semantics(&h3_spec).expect("http3 spec semantics must pass");
        assert_eq!(h3_spec.kind, SpecKind::Http3);
        assert_eq!(h3_spec.telemetry.as_ref().unwrap().region, "us-west-2");

        #[cfg(all(feature = "http3", feature = "telemetry"))]
        {
            let h3_validated = validate_str_with_env(yaml_http3, &env, EnvOptions::default())
                .expect("http3 spec must validate when http3 and telemetry are enabled");
            assert_eq!(h3_validated.spec.unwrap(), h3_spec);
        }

        #[cfg(not(feature = "http3"))]
        {
            let err = validate_str_with_env(yaml_http3, &env, EnvOptions::default())
                .expect_err("http3 disabled must fail fast");
            assert!(matches!(
                err,
                ConfigError::UnsupportedFeature {
                    feature: "http3",
                    capability: "http3",
                    ref path,
                } if path == "/kind"
            ));
        }
    }

    #[test]
    fn v04_grpc_ws_sse_specs_validate_schema_coerce_env_and_round_trip() {
        let grpc_yaml = r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  proto_files: ["${PROTO_PATH}"]
  include_paths: ["${INCLUDE_DIR}"]
  descriptor_set: "${DESC_SET}"
  reflection: "${GRPC_REFL}"
setup:
  - post: "/seed"
    hooks:
      max_operations: "${SETUP_MAX_OPS}"
phases:
  - name: "grpc_phase"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "orders"
    steps:
      - name: "create"
        grpc:
          method: "${GRPC_METHOD}"
          metadata:
            authorization: "Bearer ${GRPC_TOKEN}"
            calls_per_connection: "not-an-integer"
          json:
            item_id: "abc"
          calls_per_connection: "${CALLS_PER_CONN}"
        checks:
          - grpc_status: "${EXPECTED_GRPC_STATUS}"
"#;
        let grpc_env = HashMap::from([
            ("PROTO_PATH".to_string(), "proto/orders.proto".to_string()),
            ("INCLUDE_DIR".to_string(), "proto/".to_string()),
            ("DESC_SET".to_string(), "proto/orders.binpb".to_string()),
            ("GRPC_REFL".to_string(), "true".to_string()),
            ("SETUP_MAX_OPS".to_string(), "1500".to_string()),
            (
                "GRPC_METHOD".to_string(),
                "orders.v1.OrderService/Create".to_string(),
            ),
            ("GRPC_TOKEN".to_string(), "grpc-secret".to_string()),
            ("CALLS_PER_CONN".to_string(), "8".to_string()),
            ("EXPECTED_GRPC_STATUS".to_string(), "0".to_string()),
        ]);

        let initial_grpc = validate_str(grpc_yaml).expect("grpc pre-coercion schema must pass");
        let resolved_grpc = env::resolve_and_coerce(
            &initial_grpc.value,
            &initial_grpc.spans,
            &grpc_env,
            EnvOptions::default(),
        )
        .expect("grpc env coercion must succeed");
        validate_against_schema(
            &resolved_grpc.value,
            &initial_grpc.spans,
            &resolved_grpc.resolved_secrets,
        )
        .expect("grpc post-coercion schema must pass");
        let grpc_spec: Spec =
            serde_json::from_value(resolved_grpc.value).expect("grpc Spec must deserialize");
        assert_eq!(grpc_spec.kind, SpecKind::Grpc);
        let grpc_cfg = grpc_spec.grpc.as_ref().unwrap();
        assert_eq!(grpc_cfg.proto_files, vec!["proto/orders.proto"]);
        assert_eq!(grpc_cfg.include_paths, vec!["proto/"]);
        assert_eq!(
            grpc_cfg.descriptor_set.as_deref(),
            Some("proto/orders.binpb")
        );
        assert!(grpc_cfg.reflection);
        assert_eq!(
            grpc_spec.setup[0]
                .hooks
                .as_ref()
                .and_then(|h| h.max_operations),
            Some(1500)
        );
        let grpc_step = grpc_spec.scenarios[0].steps[0].grpc.as_ref().unwrap();
        assert_eq!(grpc_step.method, "orders.v1.OrderService/Create");
        assert_eq!(grpc_step.calls_per_connection, Some(8));
        assert_eq!(
            grpc_step
                .metadata
                .get("calls_per_connection")
                .map(String::as_str),
            Some("not-an-integer")
        );
        assert_eq!(
            grpc_spec.scenarios[0].steps[0].checks[0].grpc_status,
            Some(0)
        );
        let grpc_rt = serde_json::to_value(&grpc_spec).unwrap();
        let grpc_round_tripped: Spec = serde_json::from_value(grpc_rt)
            .expect("round-tripped grpc Spec must deserialize cleanly");
        assert_eq!(grpc_round_tripped, grpc_spec);

        // WebSocket spec
        let ws_yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "ws_phase"
    executor: "constant-vus"
    vus: 4
    duration: "5s"
scenarios:
  - name: "echo"
    steps:
      - ws:
          path: "${WS_PATH}"
          headers:
            ping_interval: "literal-header"
          send_text: "${WS_TEXT}"
          frames: "${WS_FRAMES}"
          ping_interval: "${WS_PING}"
          send_interval: "${WS_SEND}"
"#;
        let ws_env = HashMap::from([
            ("WS_PATH".to_string(), "/v1/stream".to_string()),
            ("WS_TEXT".to_string(), "hello".to_string()),
            ("WS_FRAMES".to_string(), "12".to_string()),
            ("WS_PING".to_string(), "15s".to_string()),
            ("WS_SEND".to_string(), "100ms".to_string()),
        ]);
        let initial_ws = validate_str(ws_yaml).expect("ws pre-coercion schema must pass");
        let resolved_ws = env::resolve_and_coerce(
            &initial_ws.value,
            &initial_ws.spans,
            &ws_env,
            EnvOptions::default(),
        )
        .expect("ws env coercion must succeed");
        validate_against_schema(
            &resolved_ws.value,
            &initial_ws.spans,
            &resolved_ws.resolved_secrets,
        )
        .expect("ws post-coercion schema must pass");
        let ws_spec: Spec =
            serde_json::from_value(resolved_ws.value).expect("ws Spec must deserialize");
        assert_eq!(ws_spec.kind, SpecKind::Ws);
        let ws_step = ws_spec.scenarios[0].steps[0].ws.as_ref().unwrap();
        assert_eq!(ws_step.path.as_deref(), Some("/v1/stream"));
        assert_eq!(ws_step.send_text.as_deref(), Some("hello"));
        assert_eq!(ws_step.frames, Some(12));
        assert_eq!(ws_step.ping_interval.as_deref(), Some("15s"));
        assert_eq!(ws_step.send_interval.as_deref(), Some("100ms"));

        // SSE spec (also check default collect_events: true and coerced collect_events: false)
        let sse_yaml = r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "sse_phase"
    executor: "constant-vus"
    vus: 2
    duration: "5s"
scenarios:
  - name: "events"
    steps:
      - sse:
          method: "POST"
          path: "${SSE_PATH}"
          headers:
            max_events: "header-value"
          json:
            topic: "news"
          max_events: "${SSE_MAX_EVENTS}"
          collect_events: "${SSE_COLLECT}"
        checks:
          - min_events: "${MIN_EV}"
            max_events: "${MAX_EV}"
      - sse:
          path: "/v1/default-collect"
"#;
        let sse_env = HashMap::from([
            ("SSE_PATH".to_string(), "/v1/events".to_string()),
            ("SSE_MAX_EVENTS".to_string(), "25".to_string()),
            ("SSE_COLLECT".to_string(), "false".to_string()),
            ("MIN_EV".to_string(), "1".to_string()),
            ("MAX_EV".to_string(), "25".to_string()),
        ]);
        let initial_sse = validate_str(sse_yaml).expect("sse pre-coercion schema must pass");
        let resolved_sse = env::resolve_and_coerce(
            &initial_sse.value,
            &initial_sse.spans,
            &sse_env,
            EnvOptions::default(),
        )
        .expect("sse env coercion must succeed");
        validate_against_schema(
            &resolved_sse.value,
            &initial_sse.spans,
            &resolved_sse.resolved_secrets,
        )
        .expect("sse post-coercion schema must pass");
        let sse_spec: Spec =
            serde_json::from_value(resolved_sse.value).expect("sse Spec must deserialize");
        assert_eq!(sse_spec.kind, SpecKind::Sse);
        let sse_step0 = sse_spec.scenarios[0].steps[0].sse.as_ref().unwrap();
        assert_eq!(sse_step0.method.as_deref(), Some("POST"));
        assert_eq!(sse_step0.path, "/v1/events");
        assert_eq!(sse_step0.max_events, Some(25));
        assert!(!sse_step0.collect_events);
        assert_eq!(sse_spec.scenarios[0].steps[0].checks[0].min_events, Some(1));
        assert_eq!(
            sse_spec.scenarios[0].steps[0].checks[0].max_events,
            Some(25)
        );
        let sse_step1 = sse_spec.scenarios[0].steps[1].sse.as_ref().unwrap();
        assert!(sse_step1.collect_events);
    }

    #[test]
    fn v04_unknown_fields_and_invalid_rhai_sources_fail_schema_with_source_spans() {
        let base_prefix = "\
version: \"1\"
kind: \"http\"
target: \"https://api.example.com\"
phases:
  - name: \"p\"
    executor: \"constant-arrival-rate\"
    rate: 1
    duration: \"1s\"
";
        let cases: &[(&str, &str)] = &[
            (
                "bogus_root: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "",
            ),
            (
                "grpc:\n  bogus: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/grpc",
            ),
            (
                "telemetry:\n  bogus: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/telemetry",
            ),
            (
                "telemetry:\n  prometheus_remote_write:\n    endpoint: \"https://prom.test\"\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/telemetry/prometheus_remote_write",
            ),
            (
                "telemetry:\n  otlp:\n    endpoint: \"https://otel.test\"\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/telemetry/otlp",
            ),
            (
                "telemetry:\n  metrics_server:\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/telemetry/metrics_server",
            ),
            (
                "hooks:\n  bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/hooks",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"svc/Method\"\n          bogus: 1\n",
                "/scenarios/0/steps/0/grpc",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          bogus: 1\n",
                "/scenarios/0/steps/0/ws",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/events\"\n          bogus: 1\n",
                "/scenarios/0/steps/0/sse",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n        hooks:\n          bogus: 1\n",
                "/scenarios/0/steps/0/hooks",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n        checks:\n          - status: 200\n            bogus: 1\n",
                "/scenarios/0/steps/0/checks/0",
            ),
        ];

        for (suffix, expected_path) in cases {
            let yaml = format!("{base_prefix}{suffix}");
            let err = validate_str(&yaml).expect_err("unknown field must fail schema validation");
            match err {
                ConfigError::SchemaValidation(violations) => {
                    assert_eq!(violations[0].instance_path, *expected_path);
                    let span = violations[0].span.expect("span must be recorded");
                    assert!(span.line > 0 && span.col > 0);
                }
                other => panic!("unexpected error for {expected_path}: {other:?}"),
            }
        }

        // Invalid RhaiScriptSource forms in JSON Schema
        let invalid_rhai_yamls = [
            "hooks:\n  before_request: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request: {}\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request:\n    script: \"a\"\n    path: \"b\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request:\n    script: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request:\n    path: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request:\n    unknown: \"x\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
        ];
        for suffix in invalid_rhai_yamls {
            let yaml = format!("{base_prefix}{suffix}");
            let err = validate_str(&yaml).expect_err("invalid rhaiSource must fail schema");
            match err {
                ConfigError::SchemaValidation(violations) => {
                    assert!(
                        violations[0]
                            .instance_path
                            .starts_with("/hooks/before_request")
                    );
                    assert!(violations[0].span.is_some());
                }
                other => panic!("unexpected error for invalid rhaiSource: {other:?}"),
            }
        }

        // Direct RhaiScriptSource serde deserialization validation
        assert!(serde_json::from_value::<RhaiScriptSource>(serde_json::json!("")).is_err());
        assert!(serde_json::from_value::<RhaiScriptSource>(serde_json::json!({})).is_err());
        assert!(
            serde_json::from_value::<RhaiScriptSource>(
                serde_json::json!({"script": "a", "path": "b"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"script": ""})).is_err()
        );
        assert!(
            serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"path": ""})).is_err()
        );
        assert!(
            serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"unknown": "x"}))
                .is_err()
        );
    }

    #[test]
    fn v04_post_coercion_errors_never_echo_resolved_secrets() {
        let yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.example.com/api/v1/write"
    headers:
      Authorization: "Bearer ${PROM_WRITE_TOKEN}"
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    headers:
      x-otlp-key: "${OTLP_API_KEY}"
  metrics_server:
    auth_token: "${METRICS_TOKEN}"
phases:
  - name: "ws"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "stream"
    steps:
      - ws:
          frames: "${WS_FRAMES}"
        checks:
          - grpc_status: "${GRPC_STATUS}"
"#;
        let initial = validate_str(yaml).expect("pre-coercion schema passes");
        let env = HashMap::from([
            (
                "PROM_WRITE_TOKEN".to_string(),
                "prom-secret-999".to_string(),
            ),
            ("OTLP_API_KEY".to_string(), "otlp-secret-888".to_string()),
            (
                "METRICS_TOKEN".to_string(),
                "metrics-secret-777".to_string(),
            ),
            ("WS_FRAMES".to_string(), "-1".to_string()),
            ("GRPC_STATUS".to_string(), "17".to_string()),
        ]);
        let resolved =
            env::resolve_and_coerce(&initial.value, &initial.spans, &env, EnvOptions::default())
                .expect("integers parse before schema bounds check");
        let err =
            validate_against_schema(&resolved.value, &initial.spans, &resolved.resolved_secrets)
                .expect_err(
                    "out-of-range coerced grpc_status and negative frames must fail schema",
                );
        let rendered = format!("{err:?}");
        assert!(!rendered.contains("prom-secret-999"));
        assert!(!rendered.contains("otlp-secret-888"));
        assert!(!rendered.contains("metrics-secret-777"));
    }

    fn minimal_http_spec() -> Spec {
        let env: HashMap<String, String> = HashMap::new();
        validate_str_with_env(VALID_SPEC, &env, EnvOptions::default())
            .expect("VALID_SPEC must pass")
            .spec
            .expect("Spec must materialize")
    }

    #[test]
    fn config_error_span_returns_primary_source_span() {
        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://a.test\"\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: 1\n    duration: \"1s\"\n    record_metrics: yes\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n";
        let err = validate_str(yaml).expect_err("must fail schema");
        let span = err.span().expect("schema error must expose span");
        assert_eq!(span.line, 9);

        let feature_err = ConfigError::UnsupportedFeature {
            feature: "telemetry",
            capability: "otlp",
            path: "/telemetry/otlp".to_string(),
        };
        assert!(feature_err.span().is_none());
        let msg = feature_err.to_string();
        assert!(msg.contains("/telemetry/otlp"));
        assert!(msg.contains("--features telemetry"));
        assert!(msg.contains("--all-features"));
    }

    #[test]
    fn validate_spec_semantics_enforces_target_schemes_grpc_telemetry_hooks_and_lifecycle() {
        // Target schemes per SpecKind
        let mut s = minimal_http_spec();
        s.target = "ws://example.com".to_string();
        assert!(validate_spec_semantics(&s).is_err());
        s.target = "not a url".to_string();
        assert!(validate_spec_semantics(&s).is_err());

        let mut h3 = minimal_http_spec();
        h3.kind = SpecKind::Http3;
        h3.target = "http://insecure.example.com".to_string();
        assert!(validate_spec_semantics(&h3).is_err());
        h3.target = "https://quic.example.com".to_string();
        validate_spec_semantics(&h3).unwrap();

        let mut ws = minimal_http_spec();
        ws.kind = SpecKind::Ws;
        ws.scenarios[0].steps[0] = StepConfig {
            ws: Some(WsStepConfig {
                send_text: Some("hi".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        ws.target = "https://ws.example.com".to_string();
        assert!(validate_spec_semantics(&ws).is_err());
        ws.target = "wss://ws.example.com".to_string();
        validate_spec_semantics(&ws).unwrap();

        let mut sse = minimal_http_spec();
        sse.kind = SpecKind::Sse;
        sse.scenarios[0].steps[0] = StepConfig {
            sse: Some(SseStepConfig {
                path: "/events".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sse.target = "wss://sse.example.com".to_string();
        assert!(validate_spec_semantics(&sse).is_err());
        sse.target = "https://sse.example.com".to_string();
        validate_spec_semantics(&sse).unwrap();

        let mut grpc = minimal_http_spec();
        grpc.kind = SpecKind::Grpc;
        grpc.target = "grpcs://grpc.example.com:443".to_string();
        grpc.scenarios[0].steps[0] = StepConfig {
            grpc: Some(GrpcStepConfig {
                method: "orders.v1.OrderService/Create".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        // Missing top-level spec.grpc fails
        assert!(validate_spec_semantics(&grpc).is_err());
        // Empty spec.grpc fails
        grpc.grpc = Some(GrpcSpecConfig::default());
        assert!(validate_spec_semantics(&grpc).is_err());
        // Whitespace proto_files entry fails
        grpc.grpc = Some(GrpcSpecConfig {
            proto_files: vec!["  ".to_string()],
            ..Default::default()
        });
        assert!(validate_spec_semantics(&grpc).is_err());
        // Reflection: true passes
        grpc.grpc = Some(GrpcSpecConfig {
            reflection: true,
            ..Default::default()
        });
        validate_spec_semantics(&grpc).unwrap();
        // Wrong target scheme fails
        grpc.target = "ws://grpc.example.com".to_string();
        assert!(validate_spec_semantics(&grpc).is_err());

        // spec.grpc on kind: http fails
        let mut http_with_grpc_cfg = minimal_http_spec();
        http_with_grpc_cfg.grpc = Some(GrpcSpecConfig {
            reflection: true,
            ..Default::default()
        });
        assert!(validate_spec_semantics(&http_with_grpc_cfg).is_err());

        // Telemetry semantic checks
        let mut tel = minimal_http_spec();
        tel.telemetry = Some(TelemetryConfig {
            region: "  ".to_string(),
            ..Default::default()
        });
        assert!(validate_spec_semantics(&tel).is_err());

        tel.telemetry = Some(TelemetryConfig {
            region: "local".to_string(),
            prometheus_remote_write: Some(RemoteWriteSpecConfig {
                endpoint: "ftp://prom.example.com".to_string(),
                headers: Default::default(),
                timeout: "10s".to_string(),
                interval: "10s".to_string(),
            }),
            ..Default::default()
        });
        assert!(validate_spec_semantics(&tel).is_err());

        tel.telemetry = Some(TelemetryConfig {
            region: "local".to_string(),
            otlp: Some(OtlpSpecConfig {
                endpoint: "https://otel.example.com/v1/metrics".to_string(),
                headers: Default::default(),
                timeout: "0s".to_string(),
                interval: "10s".to_string(),
            }),
            ..Default::default()
        });
        assert!(validate_spec_semantics(&tel).is_err());

        tel.telemetry = Some(TelemetryConfig {
            region: "local".to_string(),
            metrics_server: Some(MetricsServerSpecConfig {
                bind: "not-a-socket-addr".to_string(),
                auth_token: None,
            }),
            ..Default::default()
        });
        assert!(validate_spec_semantics(&tel).is_err());

        tel.telemetry = Some(TelemetryConfig {
            region: "local".to_string(),
            metrics_server: Some(MetricsServerSpecConfig {
                bind: "127.0.0.1:9090".to_string(),
                auth_token: Some("   ".to_string()),
            }),
            ..Default::default()
        });
        assert!(validate_spec_semantics(&tel).is_err());

        // Top-level hooks max_operations == 0 fails
        let mut hooked = minimal_http_spec();
        hooked.hooks = Some(HooksConfig {
            max_operations: Some(0),
            ..Default::default()
        });
        assert!(validate_spec_semantics(&hooked).is_err());

        // setup/teardown/auth.step must remain strict HTTP steps (reject ws/grpc/sse), while allowing hooks
        let mut setup_ws = minimal_http_spec();
        setup_ws.setup = vec![StepConfig {
            ws: Some(WsStepConfig::default()),
            ..Default::default()
        }];
        assert!(validate_spec_semantics(&setup_ws).is_err());

        let mut setup_hooks_ok = minimal_http_spec();
        setup_hooks_ok.setup = vec![StepConfig {
            post: Some("/seed".to_string()),
            hooks: Some(HooksConfig {
                max_operations: Some(500),
                ..Default::default()
            }),
            ..Default::default()
        }];
        validate_spec_semantics(&setup_hooks_ok).unwrap();
    }

    /// Review round 2, finding 9: `${ENV}` in the M6 cost fields (`pricing.<model>.*_per_1m`,
    /// `safety.max_estimated_cost_usd`) validates under `--allow-unresolved-env`, and still
    /// resolves to numbers when the variables are set.
    #[cfg(feature = "llm")]
    #[test]
    fn allow_unresolved_env_tolerates_placeholders_in_llm_cost_fields() {
        let yaml = r#"
version: "1"
kind: "llm"
target: "http://127.0.0.1:11434"
safety:
  max_estimated_cost_usd: "${COST}"
pricing:
  m:
    input_per_1m: "${IN}"
    output_per_1m: "${OUT}"
    cached_per_1m: "${CACHED}"
    reasoning_per_1m: "${REASONING}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - sse:
          path: "/v1/chat/completions"
          json: { model: "m", max_tokens: 16 }
"#;
        let empty_env: HashMap<String, String> = HashMap::new();
        let ok = validate_str_with_env(
            yaml,
            &empty_env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("allow_unresolved_env must allow ${ENV} in LLM cost fields");
        assert!(ok.has_unresolved_env);
        // Strict mode still requires the variables.
        assert!(validate_str_with_env(yaml, &empty_env, EnvOptions::default()).is_err());
        // Resolved: typed numbers.
        let env: HashMap<String, String> = [
            ("COST", "1.5"),
            ("IN", "2"),
            ("OUT", "4"),
            ("CACHED", "0.5"),
            ("REASONING", "4"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let spec = validate_str_with_env(yaml, &env, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        assert!(spec.safety.max_estimated_cost_usd.is_some());
    }

    #[test]
    fn allow_unresolved_env_tolerates_env_placeholders_in_target_and_still_rejects_bad_literals() {
        let empty_env: HashMap<String, String> = HashMap::new();
        let placeholder_yaml = r#"
version: "1"
kind: "http"
target: "${TARGET_URL}"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
        let ok = validate_str_with_env(
            placeholder_yaml,
            &empty_env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("allow_unresolved_env must allow ${TARGET_URL}");
        assert!(ok.has_unresolved_env);

        let bad_target_yaml = r#"
version: "1"
kind: "http"
target: "ws://wrong-scheme.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
        headers:
          Authorization: "Bearer ${UNSET_TOK}"
"#;
        let err = validate_str_with_env(
            bad_target_yaml,
            &empty_env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect_err("literal wrong target scheme must still fail with allow_unresolved_env");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/target"
        ));
    }

    #[cfg(not(feature = "protocols"))]
    #[test]
    fn check_spec_features_rejects_protocols_when_disabled() {
        for (kind, expected_cap) in [
            (SpecKind::Grpc, "grpc"),
            (SpecKind::Ws, "ws"),
            (SpecKind::Sse, "sse"),
        ] {
            let mut s = minimal_http_spec();
            s.kind = kind;
            let err = check_spec_features(&s).expect_err("disabled protocols must fail");
            assert!(matches!(
                err,
                ConfigError::UnsupportedFeature {
                    feature: "protocols",
                    capability,
                    ref path,
                } if capability == expected_cap && path == "/kind"
            ));
        }

        let mut s_grpc = minimal_http_spec();
        s_grpc.grpc = Some(GrpcSpecConfig {
            reflection: true,
            ..Default::default()
        });
        assert!(matches!(
            check_spec_features(&s_grpc),
            Err(ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability: "grpc",
                ref path,
            }) if path == "/grpc"
        ));

        let mut s_step_ws = minimal_http_spec();
        s_step_ws.scenarios[0].steps[0].ws = Some(WsStepConfig::default());
        assert!(matches!(
            check_spec_features(&s_step_ws),
            Err(ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability: "ws",
                ref path,
            }) if path == "/scenarios/0/steps/0/ws"
        ));

        let mut s_setup_sse = minimal_http_spec();
        s_setup_sse.setup = vec![StepConfig {
            sse: Some(SseStepConfig::default()),
            ..Default::default()
        }];
        assert!(matches!(
            check_spec_features(&s_setup_sse),
            Err(ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability: "sse",
                ref path,
            }) if path == "/setup/0/sse"
        ));
    }

    #[cfg(not(feature = "http3"))]
    #[test]
    fn check_spec_features_rejects_http3_when_disabled() {
        let mut s = minimal_http_spec();
        s.kind = SpecKind::Http3;
        let err = check_spec_features(&s).expect_err("disabled http3 must fail");
        assert!(matches!(
            err,
            ConfigError::UnsupportedFeature {
                feature: "http3",
                capability: "http3",
                ref path,
            } if path == "/kind"
        ));
    }

    #[cfg(not(feature = "telemetry"))]
    #[test]
    fn check_spec_features_rejects_telemetry_when_disabled() {
        let mut s = minimal_http_spec();
        s.telemetry = Some(TelemetryConfig::default());
        assert!(matches!(
            check_spec_features(&s),
            Err(ConfigError::UnsupportedFeature {
                feature: "telemetry",
                capability: "telemetry",
                ref path,
            }) if path == "/telemetry"
        ));

        s.telemetry = Some(TelemetryConfig {
            otlp: Some(OtlpSpecConfig {
                endpoint: "https://otel.example.com/v1/metrics".to_string(),
                headers: Default::default(),
                timeout: "10s".to_string(),
                interval: "10s".to_string(),
            }),
            ..Default::default()
        });
        assert!(matches!(
            check_spec_features(&s),
            Err(ConfigError::UnsupportedFeature {
                feature: "telemetry",
                capability: "otlp",
                ref path,
            }) if path == "/telemetry/otlp"
        ));
    }

    #[cfg(not(feature = "scripting"))]
    #[test]
    fn check_spec_features_rejects_scripting_when_disabled() {
        let mut s_top = minimal_http_spec();
        s_top.hooks = Some(HooksConfig {
            max_operations: Some(100),
            ..Default::default()
        });
        assert!(matches!(
            check_spec_features(&s_top),
            Err(ConfigError::UnsupportedFeature {
                feature: "scripting",
                capability: "hooks",
                ref path,
            }) if path == "/hooks"
        ));

        let mut s_step = minimal_http_spec();
        s_step.scenarios[0].steps[0].hooks = Some(HooksConfig::default());
        assert!(matches!(
            check_spec_features(&s_step),
            Err(ConfigError::UnsupportedFeature {
                feature: "scripting",
                capability: "hooks",
                ref path,
            }) if path == "/scenarios/0/steps/0/hooks"
        ));

        let mut s_auth = minimal_http_spec();
        s_auth.auth = Some(AuthConfig {
            refresh_interval: Some("5m".to_string()),
            step: Some(StepConfig {
                post: Some("/auth".to_string()),
                hooks: Some(HooksConfig::default()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(matches!(
            check_spec_features(&s_auth),
            Err(ConfigError::UnsupportedFeature {
                feature: "scripting",
                capability: "hooks",
                ref path,
            }) if path == "/auth/step/hooks"
        ));
    }

    #[test]
    fn allow_unresolved_env_with_unparsed_typed_fields_enforces_feature_gates_and_semantics() {
        let empty_env: HashMap<String, String> = HashMap::new();
        let allow_opts = EnvOptions {
            allow_unresolved_env: true,
        };

        let grpc_yaml = r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  reflection: "${UNSET_REFL}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: "${UNSET_VUS}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Create"
          calls_per_connection: "${UNSET_CALLS}"
        checks:
          - grpc_status: "${UNSET_STATUS}"
"#;
        let grpc_res = validate_str_with_env(grpc_yaml, &empty_env, allow_opts);
        #[cfg(not(feature = "protocols"))]
        assert!(matches!(
            grpc_res,
            Err(ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability: "grpc",
                ref path,
            }) if path == "/kind"
        ));
        #[cfg(feature = "protocols")]
        {
            let validated = grpc_res.expect("grpc with unresolved env placeholders must pass");
            assert!(validated.has_unresolved_env);
            assert!(validated.spec.is_none());
        }

        let ws_yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - ws:
          send_text: "hello"
          frames: "${UNSET_FRAMES}"
"#;
        let ws_res = validate_str_with_env(ws_yaml, &empty_env, allow_opts);
        #[cfg(not(feature = "protocols"))]
        assert!(matches!(
            ws_res,
            Err(ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability: "ws",
                ref path,
            }) if path == "/kind"
        ));
        #[cfg(feature = "protocols")]
        assert!(ws_res.is_ok());

        let sse_yaml = r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - sse:
          path: "/events"
          max_events: "${UNSET_MAX}"
        checks:
          - min_events: 5
            max_events: "${UNSET_MAX}"
      - sse:
          path: "/events2"
        checks:
          - min_events: "${UNSET_MIN}"
            max_events: 5
"#;
        let sse_res = validate_str_with_env(sse_yaml, &empty_env, allow_opts);
        #[cfg(not(feature = "protocols"))]
        assert!(matches!(
            sse_res,
            Err(ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability: "sse",
                ref path,
            }) if path == "/kind"
        ));
        #[cfg(feature = "protocols")]
        assert!(
            sse_res.is_ok(),
            "min_events: 5 + max_events: ${{UNSET_MAX}} must not fail bogus numeric comparison"
        );

        let h3_yaml = r#"
version: "1"
kind: "http3"
target: "https://quic.example.com"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: "${UNSET_VUS}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
        let h3_res = validate_str_with_env(h3_yaml, &empty_env, allow_opts);
        #[cfg(not(feature = "http3"))]
        assert!(matches!(
            h3_res,
            Err(ConfigError::UnsupportedFeature {
                feature: "http3",
                capability: "http3",
                ref path,
            }) if path == "/kind"
        ));
        #[cfg(feature = "http3")]
        assert!(h3_res.is_ok());

        let tel_yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
        let tel_res = validate_str_with_env(tel_yaml, &empty_env, allow_opts);
        #[cfg(not(feature = "telemetry"))]
        assert!(matches!(
            tel_res,
            Err(ConfigError::UnsupportedFeature {
                feature: "telemetry",
                capability: "otlp",
                ref path,
            }) if path == "/telemetry/otlp"
        ));
        #[cfg(feature = "telemetry")]
        assert!(tel_res.is_ok());

        let hooks_yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  max_operations: "${UNSET_MAX_OPS}"
  before_request: "fn before_request(req) {}"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
        let hooks_res = validate_str_with_env(hooks_yaml, &empty_env, allow_opts);
        #[cfg(not(feature = "scripting"))]
        assert!(matches!(
            hooks_res,
            Err(ConfigError::UnsupportedFeature {
                feature: "scripting",
                capability: "hooks",
                ref path,
            }) if path == "/hooks"
        ));
        #[cfg(feature = "scripting")]
        assert!(hooks_res.is_ok());

        // Concrete semantic errors must still fail even when rate/vus are unresolved placeholders.
        let bad_duration_yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "0s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
        let err = validate_str_with_env(bad_duration_yaml, &empty_env, allow_opts)
            .expect_err("duration: 0s alongside unresolved rate must fail SemanticValidation");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/phases/0/duration"
        ));

        #[cfg(feature = "http3")]
        {
            let bad_h3_target = r#"
version: "1"
kind: "http3"
target: "http://insecure.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#;
            let err = validate_str_with_env(bad_h3_target, &empty_env, allow_opts)
                .expect_err("http:// on http3 alongside unresolved rate must fail");
            assert!(matches!(
                err,
                ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/target"
            ));
        }

        #[cfg(feature = "scripting")]
        {
            let bad_hooks_ops = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  max_operations: 0
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#;
            let err = validate_str_with_env(bad_hooks_ops, &empty_env, allow_opts)
                .expect_err("hooks.max_operations: 0 alongside unresolved rate must fail");
            assert!(matches!(
                err,
                ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/hooks/max_operations"
            ));
        }

        #[cfg(feature = "protocols")]
        {
            let bad_grpc_method = r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com"
grpc:
  reflection: true
phases:
  - name: "p"
    executor: "constant-vus"
    vus: "${UNSET_VUS}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - grpc:
          method: "InvalidMethod"
"#;
            let err = validate_str_with_env(bad_grpc_method, &empty_env, allow_opts)
                .expect_err("invalid grpc.method alongside unresolved vus must fail");
            assert!(matches!(
                err,
                ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/scenarios/0/steps/0/grpc/method"
            ));

            let bad_http_grpc_check = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
        checks:
          - grpc_status: "${UNSET_STATUS}"
"#;
            let err = validate_str_with_env(bad_http_grpc_check, &empty_env, allow_opts)
                .expect_err("grpc_status placeholder on kind: http must still fail");
            assert!(matches!(
                err,
                ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/scenarios/0/steps/0/checks/0/grpc_status"
            ));
        }
    }

    #[test]
    fn allow_unresolved_env_accepts_duration_or_env_placeholders() {
        let empty_env: HashMap<String, String> = HashMap::new();
        let yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
timeouts:
  connect: "${CONNECT_TIMEOUT}"
  tls: "${TLS_TIMEOUT}"
  request: "${REQUEST_TIMEOUT}"
  graceful_stop: "${GRACEFUL_STOP}"
safety:
  abort_on:
    error_rate: 0.25
    window: "${ABORT_WIN}"
auth:
  refresh_interval: "${REFRESH}"
  step:
    post: "/auth/token"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "${PHASE_DUR}"
scenarios:
  - name: "s1"
    steps:
      - get: "/health"
"#;
        let validated = validate_str_with_env(
            yaml,
            &empty_env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("durationOrEnv placeholders must pass with allow_unresolved_env: true");
        assert!(validated.has_unresolved_env);
        let spec = validated
            .spec
            .expect("Spec must still deserialize when only durationOrEnv fields are unresolved");
        assert!(validate_spec(&spec).is_err());

        // Also passes when combined with an unresolved intOrEnv field.
        let combined = yaml.replace("vus: 2", "vus: \"${UNSET_VUS}\"");
        let combined_res = validate_str_with_env(
            &combined,
            &empty_env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("durationOrEnv + intOrEnv placeholders must pass");
        assert!(combined_res.has_unresolved_env);
        assert!(combined_res.spec.is_none());
    }

    #[test]
    fn replay_env_coercion_and_secret_redaction_cover_h1_fields() {
        let yaml = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "${TRACE_SOURCE}"
  format: "har"
  speed: "${REPLAY_SPEED}"
  allow_mutations: "${ALLOW_MUT}"
  preserve_auth: "${PRESERVE_AUTH}"
  replay_recorded_hosts: "${REPLAY_HOSTS}"
"#;
        let valid_env = HashMap::from([
            ("TRACE_SOURCE".to_string(), "./trace.har".to_string()),
            ("REPLAY_SPEED".to_string(), "2.5".to_string()),
            ("ALLOW_MUT".to_string(), "true".to_string()),
            ("PRESERVE_AUTH".to_string(), "false".to_string()),
            ("REPLAY_HOSTS".to_string(), "true".to_string()),
        ]);
        let validated = validate_str_with_env(yaml, &valid_env, EnvOptions::default())
            .expect("valid replay env vars must coerce and validate");
        assert!(!validated.has_unresolved_env);
        let replay = replay_config_from_value(&validated.document.value)
            .expect("replay config parses")
            .expect("replay block present");
        assert_eq!(replay.source, "./trace.har");
        assert!((replay.speed - 2.5).abs() < f64::EPSILON);
        assert!(replay.allow_mutations);
        assert!(!replay.preserve_auth);
        assert!(replay.replay_recorded_hosts);

        // Out-of-range coerced number fails post-coercion schema validation without echoing value.
        let out_of_range_env = HashMap::from([
            ("TRACE_SOURCE".to_string(), "./trace.har".to_string()),
            ("REPLAY_SPEED".to_string(), "0.0005".to_string()),
            ("ALLOW_MUT".to_string(), "false".to_string()),
            ("PRESERVE_AUTH".to_string(), "false".to_string()),
            ("REPLAY_HOSTS".to_string(), "false".to_string()),
        ]);
        let schema_err = validate_str_with_env(yaml, &out_of_range_env, EnvOptions::default())
            .expect_err("speed below 0.001 must fail post-coercion schema validation");
        assert!(matches!(schema_err, ConfigError::SchemaValidation(_)));
        assert!(!format!("{schema_err}").contains("0.0005"));

        // Invalid scalar coercion rejects without echoing secret env values.
        let bad_bool_env = HashMap::from([
            ("TRACE_SOURCE".to_string(), "./trace.har".to_string()),
            ("REPLAY_SPEED".to_string(), "1.0".to_string()),
            ("ALLOW_MUT".to_string(), "secret-bool-flag".to_string()),
            ("PRESERVE_AUTH".to_string(), "false".to_string()),
            ("REPLAY_HOSTS".to_string(), "false".to_string()),
        ]);
        let env_err = validate_str_with_env(yaml, &bad_bool_env, EnvOptions::default())
            .expect_err("invalid boolean env var must fail coercion");
        assert!(matches!(env_err, ConfigError::EnvResolution(_)));
        assert!(!format!("{env_err:?}").contains("secret-bool-flag"));
    }

    #[test]
    fn replay_validation_runs_across_all_validate_str_with_env_branches() {
        let empty_env: HashMap<String, String> = HashMap::new();
        let allow_opts = EnvOptions {
            allow_unresolved_env: true,
        };

        // Branch 1 (!has_unresolved): literal whitespace source fails SemanticValidation.
        let branch1_bad = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "   "
"#;
        let err = validate_str_with_env(branch1_bad, &empty_env, EnvOptions::default())
            .expect_err("whitespace replay.source must fail in branch 1");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
        ));

        // Branch 1 (!has_unresolved): resolved whitespace env var fails SemanticValidation.
        let branch1_env_ws = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "${WS_SRC}"
"#;
        let ws_env = HashMap::from([("WS_SRC".to_string(), "   ".to_string())]);
        let err = validate_str_with_env(branch1_env_ws, &ws_env, EnvOptions::default())
            .expect_err("resolved whitespace replay.source must fail in branch 1");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
        ));

        // Branch 2 (has_unresolved, Spec deserializes): unresolved /replay/* placeholders succeed.
        let branch2_ok = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "${UNSET_SRC}"
  speed: "${UNSET_SPEED}"
  allow_mutations: "${UNSET_MUT}"
  preserve_auth: "${UNSET_AUTH}"
  replay_recorded_hosts: "${UNSET_HOSTS}"
"#;
        let ok2 = validate_str_with_env(branch2_ok, &empty_env, allow_opts)
            .expect("unresolved /replay/* placeholders must pass with allow_unresolved_env");
        assert!(ok2.has_unresolved_env);
        assert!(ok2.spec.is_some());

        // Branch 2 (has_unresolved, Spec deserializes): whitespace source alongside unresolved speed fails.
        let branch2_bad = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "   "
  speed: "${UNSET_SPEED}"
"#;
        let err = validate_str_with_env(branch2_bad, &empty_env, allow_opts)
            .expect_err("whitespace replay.source must fail in branch 2");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
        ));

        // Branch 3 (has_unresolved, Spec fails direct deserialization due to safety.max_rps placeholder):
        let branch3_ok = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
safety:
  max_rps: "${UNSET_RPS}"
replay:
  source: "${UNSET_SRC}"
  speed: "${UNSET_SPEED}"
"#;
        let ok3 = validate_str_with_env(branch3_ok, &empty_env, allow_opts)
            .expect("unresolved replay + safety.max_rps must pass in branch 3");
        assert!(ok3.has_unresolved_env);
        assert!(ok3.spec.is_none());

        let branch3_bad = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
safety:
  max_rps: "${UNSET_RPS}"
replay:
  source: "   "
  speed: "${UNSET_SPEED}"
"#;
        let err = validate_str_with_env(branch3_bad, &empty_env, allow_opts)
            .expect_err("whitespace replay.source must fail in branch 3");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
        ));
    }

    #[test]
    fn required_features_flag_llm_for_spec_and_policy_cost_controls() {
        let mut s = minimal_http_spec();
        assert!(required_spec_features(&s).is_empty());

        s.safety.max_estimated_cost_usd = Some(100_000);
        let req = required_spec_features(&s);
        assert_eq!(
            req,
            vec![(
                "llm",
                "max_estimated_cost_usd",
                "/safety/max_estimated_cost_usd".to_string()
            )]
        );
        let slim = CompiledFeatures {
            protocols: true,
            http3: true,
            telemetry: true,
            scripting: true,
            llm: false,
            m5_spec: true,
            wasm_hooks: false,
            object_store: false,
            ceiling_presence: false,
        };
        assert!(CompiledFeatures::current().ceiling_presence);
        assert!(CompiledFeatures::current().supports("ceiling-presence"));
        assert!(CompiledFeatures::current().supports("ceiling_presence"));
        assert!(!slim.supports("ceiling-presence"));
        assert!(!slim.supports("ceiling_presence"));
        assert!(matches!(
            check_spec_features_against(&s, slim),
            Err(ConfigError::UnsupportedFeature {
                feature: "llm",
                capability: "max_estimated_cost_usd",
                ref path,
            }) if path == "/safety/max_estimated_cost_usd"
        ));

        s.safety.max_estimated_cost_usd = None;
        s.pricing.insert(
            "gpt-4o-mini".to_string(),
            crate::safety::ModelPricing {
                input_per_1m: 150,
                output_per_1m: 600,
                cached_per_1m: None,
                reasoning_per_1m: None,
            },
        );
        assert_eq!(
            required_spec_features(&s),
            vec![("llm", "pricing", "/pricing".to_string())]
        );

        let val = serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "http://127.0.0.1:8080",
            "safety": { "max_estimated_cost_usd": 0.5 },
            "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
        });
        #[cfg(not(feature = "llm"))]
        assert!(matches!(
            check_value_features(&val),
            Err(ConfigError::UnsupportedFeature {
                feature: "llm",
                capability: "max_estimated_cost_usd",
                ref path,
            }) if path == "/safety/max_estimated_cost_usd"
        ));
        #[cfg(feature = "llm")]
        assert!(check_value_features(&val).is_ok());

        // Policy-level helpers: plain HTTP spec + active policy cap or pricing requires `llm`.
        let plain = minimal_http_spec();
        let cap_policy = crate::safety::EffectivePolicy {
            max_estimated_cost_usd: Some(50_000),
            ..Default::default()
        };
        assert_eq!(
            required_policy_features(&cap_policy),
            vec![(
                "llm",
                "llm_cost_cap",
                "/safety/max_estimated_cost_usd".to_string()
            )]
        );
        assert!(matches!(
            check_policy_features_against(&cap_policy, slim),
            Err(ConfigError::UnsupportedFeature {
                feature: "llm",
                capability: "llm_cost_cap",
                ..
            })
        ));
        let mut pricing_policy = crate::safety::EffectivePolicy::default();
        pricing_policy.pricing.insert(
            "*".to_string(),
            crate::safety::ModelPricing {
                input_per_1m: 100,
                output_per_1m: 200,
                cached_per_1m: None,
                reasoning_per_1m: None,
            },
        );
        assert_eq!(
            required_policy_features(&pricing_policy),
            vec![("llm", "llm_pricing", "/pricing".to_string())]
        );
        assert_eq!(
            required_run_features(&plain, &cap_policy),
            vec![(
                "llm",
                "llm_cost_cap",
                "/safety/max_estimated_cost_usd".to_string()
            )]
        );
        // No duplicate `"llm"` entry when both spec and policy require `llm`.
        let mut llm_spec = minimal_http_spec();
        llm_spec.kind = SpecKind::Llm;
        let merged = required_run_features(&llm_spec, &cap_policy);
        assert_eq!(
            merged.iter().filter(|(f, _, _)| *f == "llm").count(),
            1,
            "{merged:?}"
        );
    }
}

#[cfg(test)]
mod wasm_hook_config_tests {
    use super::*;

    const BASE: &str = "\
version: \"1\"
kind: \"http\"
target: \"https://api.example.com\"
phases:
  - name: \"p\"
    executor: \"constant-arrival-rate\"
    rate: 1
    duration: \"1s\"
";

    fn spec_with_hooks(hooks: &str) -> String {
        format!("{BASE}{hooks}scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n")
    }

    #[test]
    fn wasm_hook_values_pass_schema_and_deserialize() {
        for hooks in [
            "hooks:\n  before_request:\n    wasm_path: \"hooks/sign.wasm\"\n",
            "hooks:\n  after_response:\n    wasm_inline: \"AGFzbQEAAAA=\"\n",
        ] {
            let yaml = spec_with_hooks(hooks);
            let doc = validate_str(&yaml).expect("wasm hook value must pass schema");
            let spec: Spec = serde_json::from_value(doc.value).expect("deserialize");
            let blocks = spec_hooks_blocks(&spec);
            assert_eq!(blocks.len(), 1);
            assert!(blocks[0].1.has_wasm());
            assert!(!blocks[0].1.needs_rhai());
            assert!(spec_has_wasm_hooks(&spec));
            let required = required_spec_features(&spec);
            assert!(
                required.iter().any(|(f, c, p)| *f == "wasm-hooks"
                    && *c == "wasm_hooks"
                    && p.starts_with("/hooks/")),
                "{required:?}"
            );
            assert!(!required.iter().any(|(f, _, _)| *f == "scripting"));
            let no_wasm = CompiledFeatures {
                wasm_hooks: false,
                ..CompiledFeatures::current()
            };
            assert!(matches!(
                check_spec_features_against(&spec, no_wasm),
                Err(ConfigError::UnsupportedFeature {
                    feature: "wasm-hooks",
                    ..
                })
            ));
            let with_wasm = CompiledFeatures {
                wasm_hooks: true,
                ..CompiledFeatures::current()
            };
            assert!(with_wasm.supports("wasm-hooks"));
        }
    }

    #[test]
    fn hybrid_and_double_wasm_values_are_rejected() {
        for hooks in [
            "hooks:\n  before_request:\n    script: \"x\"\n    wasm_path: \"a.wasm\"\n",
            "hooks:\n  before_request:\n    path: \"a.rhai\"\n    wasm_inline: \"AGFzbQEAAAA=\"\n",
            "hooks:\n  before_request:\n    wasm_path: \"a.wasm\"\n    wasm_inline: \"AGFzbQEAAAA=\"\n",
            "hooks:\n  before_request:\n    wasm_path: \"\"\n",
        ] {
            let yaml = spec_with_hooks(hooks);
            assert!(
                matches!(validate_str(&yaml), Err(ConfigError::SchemaValidation(_))),
                "schema must reject {hooks}"
            );
        }
        for value in [
            serde_json::json!({"script": "x", "wasm_path": "a.wasm"}),
            serde_json::json!({"path": "a.rhai", "wasm_inline": "AGFz"}),
            serde_json::json!({"wasm_path": "a.wasm", "wasm_inline": "AGFz"}),
            serde_json::json!({"wasm_inline": ""}),
        ] {
            assert!(
                serde_json::from_value::<RhaiScriptSource>(value.clone()).is_err(),
                "{value}"
            );
        }
        let hybrid = RhaiScriptSource {
            script: Some("x".into()),
            wasm_path: Some("a.wasm".into()),
            ..Default::default()
        };
        let hooks = HooksConfig {
            before_request: Some(hybrid),
            ..Default::default()
        };
        assert!(matches!(
            lifecycle::validate_hooks(&hooks, "/hooks"),
            Err(ConfigError::SemanticValidation { ref instance_path, ref message })
                if instance_path == "/hooks/before_request" && message.contains("cannot mix")
        ));
    }

    #[test]
    fn mixed_rhai_and_wasm_blocks_require_both_features() {
        let yaml = spec_with_hooks(
            "hooks:\n  before_request: \"fn before_request(req) {}\"\n  after_response:\n    wasm_path: \"a.wasm\"\n",
        );
        let doc = validate_str(&yaml).expect("schema");
        let spec: Spec = serde_json::from_value(doc.value).expect("deserialize");
        let features: Vec<&str> = required_spec_features(&spec)
            .into_iter()
            .map(|(f, _, _)| f)
            .collect();
        assert!(features.contains(&"scripting"));
        assert!(features.contains(&"wasm-hooks"));
    }

    #[test]
    fn object_store_feature_parity_covers_specs_values_and_compiled_features() {
        assert_eq!(
            CompiledFeatures::current().object_store,
            cfg!(feature = "object-store")
        );
        assert_eq!(
            CompiledFeatures::current().supports("object-store"),
            cfg!(feature = "object-store")
        );
        assert_eq!(
            CompiledFeatures::current().supports("object_store"),
            cfg!(feature = "object-store")
        );
        let no_obj = CompiledFeatures {
            object_store: false,
            ..CompiledFeatures::current()
        };
        assert_eq!(
            no_obj.missing_from(&["object-store", "m5-spec"]),
            vec!["object-store"]
        );
        let with_obj = CompiledFeatures {
            object_store: true,
            ..no_obj
        };
        assert!(
            with_obj
                .missing_from(&["object-store", "m5-spec"])
                .is_empty()
        );

        let s3_yaml = format!(
            "{BASE}feeders:\n  users:\n    path: \"s3://bucket/users.csv\"\n    mode: \"unique\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/{{{{users.id}}}}\"\n"
        );
        let s3_spec: Spec = serde_json::from_value(validate_str(&s3_yaml).unwrap().value).unwrap();
        assert_eq!(
            required_spec_features(&s3_spec),
            vec![(
                "object-store",
                "object_store",
                "/feeders/users/path".to_string()
            )]
        );
        let err = check_spec_features_against(&s3_spec, no_obj).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("object-store") && msg.contains("object_store"),
            "{msg}"
        );
        assert!(matches!(
            err,
            ConfigError::UnsupportedFeature {
                feature: "object-store",
                capability: "object_store",
                ref path,
            } if path == "/feeders/users/path"
        ));
        assert!(check_spec_features_against(&s3_spec, with_obj).is_ok());

        // Remote https:// anonymous feeder also requires object-store.
        let https_val = serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "https://api.example.com",
            "feeders": { "u": { "path": "https://cdn.example.com/u.csv" } },
            "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
        });
        let val_err = check_value_features_against(&https_val, no_obj).unwrap_err();
        assert!(matches!(
            val_err,
            ConfigError::UnsupportedFeature {
                feature: "object-store",
                capability: "object_store",
                ref path,
            } if path == "/feeders/u/path"
        ));
        assert!(check_value_features_against(&https_val, with_obj).is_ok());

        // Feeder with unresolved path + object_store block also requires object-store.
        let unresolved_store_val = serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "https://api.example.com",
            "feeders": {
                "u": {
                    "path": "${FEEDER_URI}",
                    "object_store": { "region": "us-east-1" }
                }
            },
            "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
        });
        let store_err = check_value_features_against(&unresolved_store_val, no_obj).unwrap_err();
        assert!(matches!(
            store_err,
            ConfigError::UnsupportedFeature {
                feature: "object-store",
                capability: "object_store",
                ref path,
            } if path == "/feeders/u/object_store"
        ));
        assert!(check_value_features_against(&unresolved_store_val, with_obj).is_ok());

        // Local file feeder does not require object-store.
        let local_val = serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "https://api.example.com",
            "feeders": { "u": { "path": "data/users.csv" } },
            "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
        });
        assert!(check_value_features_against(&local_val, no_obj).is_ok());
    }

    #[test]
    fn validate_step_targets_fails_closed_on_deny_all_hosts() {
        let yaml = r#"
version: "1"
kind: http
target: "https://api.example.com"
phases:
  - name: p
    executor: constant-vus
    vus: 1
    duration: 1s
scenarios:
  - name: s
    steps:
      - get: "/health"
"#;
        let spec = validate_str_with_env(
            yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();
        let deny_all = crate::safety::SsrfPolicy {
            deny_all_hosts: true,
            ..Default::default()
        };
        let err = validate_step_targets(&spec, &deny_all).unwrap_err();
        assert!(
            matches!(err, ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/target"),
            "expected /target SemanticValidation, got {err:?}"
        );

        // Full-URL step path also fails closed when target is not checked or after target.
        let full_url_yaml = r#"
version: "1"
kind: http
target: "https://api.example.com"
phases:
  - name: p
    executor: constant-vus
    vus: 1
    duration: 1s
scenarios:
  - name: s
    steps:
      - get: "https://other.example.com/hook"
"#;
        let full_spec = validate_str_with_env(
            full_url_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();
        let err_full = validate_step_targets(&full_spec, &deny_all).unwrap_err();
        assert!(
            matches!(err_full, ConfigError::SemanticValidation { .. }),
            "expected SemanticValidation, got {err_full:?}"
        );
    }
}
