//! Compiled feature flags and typed [`Spec`] feature capability checks.

use super::super::loader::ConfigError;
use super::super::semantics::{all_spec_steps, scenario_steps};
use super::super::types::{
    ExtractSource, GrpcMode, HooksConfig, Spec, SpecKind, StepConfig, StepProtocol,
};
use crate::util::text::escape_json_pointer;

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
    #[cfg(test)]
    #[must_use]
    pub(crate) fn missing_from(&self, required: &[&'static str]) -> Vec<&'static str> {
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
