//! Compiled Cargo feature capability detection and spec/policy/value feature gates.

use serde_json::Value;

use super::loader::ConfigError;
use super::semantics::{all_spec_steps, scenario_steps};
use super::types::{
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
