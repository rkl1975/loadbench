//! Feature capability checks over raw JSON spec values with unresolved `${ENV_VAR}` fields.

use serde_json::Value;

use super::super::loader::ConfigError;
use super::spec_check::CompiledFeatures;
use crate::util::text::escape_json_pointer;

/// Verify that every optional capability used by a raw JSON spec [`Value`] is compiled into this
/// build.
///
/// Mirrors [`check_spec_features`](super::check_spec_features) for documents that contain unresolved `${ENV_VAR}` placeholders
/// in typed (`intOrEnv`/`numberOrEnv`/`boolOrEnv`) fields and cannot yet deserialize into [`Spec`](super::super::types::Spec).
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
