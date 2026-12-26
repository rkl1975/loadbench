//! Static pre-flight LLM cost planning, dial-target discovery, and token-limit parsing.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::config::{ConfigError, LlmProfile, Spec, SpecKind, StepConfig};
use crate::safety::EffectivePolicy;

use super::pricing::{ModelPricing, builtin_pricing_table, lookup_pricing};

/// Output-token reservation used in standalone CLI mode when an LLM request omits `max_tokens`
/// while a cost cap is active (maintainer decision D5).
pub const DEFAULT_RESERVATION_MAX_TOKENS: u64 = 4096;

/// Static, per-step cost recipe resolved by [`plan_llm_costs`] before the run starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmCostRule {
    /// Model name as written in the spec (`None` when templated or absent).
    pub model: Option<String>,
    /// Effective pricing after floors (all-zero for loopback targets without pricing).
    pub pricing: ModelPricing,
    /// `true` when the step targets a loopback host.
    pub loopback: bool,
    /// Output-token reservation used when a rendered request body carries no readable
    /// `max_tokens`: the spec literal, else [`DEFAULT_RESERVATION_MAX_TOKENS`].
    pub fallback_max_tokens: u64,
}

impl LlmCostRule {
    /// Output-token limit reserved for one rendered request body: its literal `max_tokens` (or
    /// provider equivalent), else [`Self::fallback_max_tokens`].
    #[must_use]
    pub fn max_tokens_for(&self, body: Option<&[u8]>) -> u64 {
        body.and_then(|b| serde_json::from_slice::<Value>(b).ok())
            .and_then(|v| request_max_tokens(&v))
            .unwrap_or(self.fallback_max_tokens)
    }

    /// Worst-case reservation for one rendered request body.
    #[must_use]
    pub fn reservation_nano(&self, prompt_est: u64, body: Option<&[u8]>) -> u64 {
        self.pricing
            .reservation_nano(prompt_est, self.max_tokens_for(body))
    }
}

/// JSON pointers that carry an output-token limit across provider request formats.
const MAX_TOKEN_POINTERS: &[&str] = &[
    "/max_completion_tokens",
    "/max_tokens",
    "/max_output_tokens",
    "/generationConfig/maxOutputTokens",
    "/generation_config/max_output_tokens",
    "/max_new_tokens",
    "/parameters/max_new_tokens",
    "/options/num_predict",
];

fn as_token_count(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Output-token limit (`max_tokens` and provider equivalents) of a request body, if literal.
///
/// Returns the **largest** limit over every present pointer: a server may ignore one field and
/// honour another, so a small decoy limit next to a large real one must not shrink the
/// worst-case reservation (review round 2). If any present pointer is not a non-negative
/// integer (templated, negative "unlimited" sentinel, `null`, ...), the limit is treated as
/// unbounded and `None` is returned (fail closed: exit `3` under an operator cap, else the
/// [`DEFAULT_RESERVATION_MAX_TOKENS`] / spec fallback).
#[must_use]
pub fn request_max_tokens(body: &Value) -> Option<u64> {
    let mut max = None;
    for pointer in MAX_TOKEN_POINTERS {
        if let Some(v) = body.pointer(pointer) {
            let n = as_token_count(v)?;
            max = Some(max.map_or(n, |m: u64| m.max(n)));
        }
    }
    max
}

fn is_templated(s: &str) -> bool {
    s.contains("{{") || s.contains("${")
}

fn body_model(body: Option<&Value>) -> Option<String> {
    let model = body?.get("model")?.as_str()?.trim();
    (!model.is_empty() && !is_templated(model)).then(|| model.to_string())
}

/// Parse a Gemini-style `models/<name>:` URL path segment.
///
/// Returns `None` when `path` does not contain a `models/` segment, `Some(Some(name))` when it
/// carries a literal non-empty model name, and `Some(None)` when the segment is empty or templated.
fn gemini_path_model(path: &str) -> Option<Option<String>> {
    let path = path.split('?').next().unwrap_or(path);
    let rest = if let Some(idx) = path.find("/models/") {
        &path[idx + "/models/".len()..]
    } else {
        path.strip_prefix("models/")?
    };
    let name = rest.split([':', '/']).next().unwrap_or(rest).trim();
    Some((!name.is_empty() && !is_templated(name)).then(|| name.to_string()))
}

/// Model name addressed by a request: the body `model` field, else a Gemini-style
/// `models/<name>:` path segment. Templated values yield `None`.
#[must_use]
pub fn request_model(body: Option<&Value>, path: &str) -> Option<String> {
    body_model(body).or_else(|| gemini_path_model(path).flatten())
}

/// Profile-aware model extraction: for `gemini_sse`, Gemini routes the model via the
/// `/models/<name>:` URL path segment and ignores body `model`, so any `models/` segment in `path`
/// takes precedence over `body.get("model")` (including templated segments, which yield `None` so
/// a body decoy cannot hijack pricing). Falls back to `body.get("model")` only when `path` has no
/// `models/` segment.
#[must_use]
pub fn request_model_for_profile(
    profile: Option<LlmProfile>,
    body: Option<&Value>,
    path: &str,
) -> Option<String> {
    if profile == Some(LlmProfile::GeminiSse) {
        if let Some(path_model) = gemini_path_model(path) {
            return path_model;
        }
        return body_model(body);
    }
    request_model(body, path)
}

/// `true` when `url`'s host is a loopback address or `localhost`.
///
/// Templated URLs (`{{...}}` / `${...}`) are never loopback (fail closed): `{` and `}` are legal
/// in WHATWG domains, so `http://{{h}}.localhost` would otherwise parse as a `.localhost` host
/// while rendering to an arbitrary external URL.
#[must_use]
pub fn is_loopback_url(url: &str) -> bool {
    if is_templated(url) {
        return false;
    }
    crate::util::net::is_loopback_url(
        url,
        crate::util::net::LoopbackOptions {
            allow_localhost_subdomains: false,
            allow_trailing_dot: false,
            allow_ipv4_mapped: true,
        },
    )
}

/// URL an LLM step dials, mirroring the runtime `join_target_and_path`: an absolute `sse.path`
/// (scheme matched case-insensitively, like `lifecycle::is_full_url`) wins over the step / spec
/// `target`. A templated `sse.path` that does not start with `/` can render into an absolute URL,
/// so it is returned as-is and is never loopback (fail closed).
fn step_dial_url<'a>(spec: &'a Spec, step: &'a StepConfig, sse_path: &'a str) -> &'a str {
    if crate::engine::lifecycle::is_full_url(sse_path)
        || (is_templated(sse_path) && !sse_path.starts_with('/'))
    {
        sse_path
    } else {
        step.target.as_deref().unwrap_or(&spec.target)
    }
}

fn is_llm_step(kind: SpecKind, step: &StepConfig) -> bool {
    step.sse
        .as_ref()
        .is_some_and(|sse| kind == SpecKind::Llm || sse.profile.is_some())
}

fn step_body(step: &StepConfig) -> Option<Value> {
    let sse = step.sse.as_ref()?;
    if let Some(req) = &sse.llm {
        // `sse.llm` preset (#116): seed from `extra_body` and place `model` / `max_tokens` in the
        // profile-native keys, mirroring `protocols::llm_request::build_request_body` (Gemini
        // names the model in the URL path instead, which `request_model` reads).
        let mut body = req.extra_body.clone().unwrap_or_default();
        let profile = sse.profile.unwrap_or(LlmProfile::OpenaiChat);
        if profile == LlmProfile::GeminiSse {
            body.remove("model");
        } else if let Some(model) = &req.model {
            body.insert("model".to_string(), Value::String(model.clone()));
        }
        if let Some(max_tokens) = req.max_tokens {
            match profile {
                LlmProfile::OpenaiChat | LlmProfile::AnthropicMessages | LlmProfile::CustomSse => {
                    body.insert("max_tokens".to_string(), Value::from(max_tokens));
                }
                LlmProfile::OpenaiResponses => {
                    body.insert("max_output_tokens".to_string(), Value::from(max_tokens));
                }
                LlmProfile::GeminiSse => {
                    let mut gen_cfg = body
                        .remove("generationConfig")
                        .and_then(|v| match v {
                            Value::Object(m) => Some(m),
                            _ => None,
                        })
                        .unwrap_or_default();
                    gen_cfg.insert("maxOutputTokens".to_string(), Value::from(max_tokens));
                    body.insert("generationConfig".to_string(), Value::Object(gen_cfg));
                }
            }
        }
        return Some(Value::Object(body));
    }
    sse.json.clone().or_else(|| {
        sse.body
            .as_deref()
            .and_then(|b| serde_json::from_str::<Value>(b).ok())
    })
}

/// One LLM request site of a spec (scenario, `setup`, `teardown` or `auth` step), as seen by the
/// MCP sandbox's `allow_external_llm` guardrail (M6 #121).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmDialTarget {
    /// JSON pointer of the step (`/scenarios/0/steps/1`, `/setup/0`, `/auth/step`).
    pub instance_path: String,
    /// URL the request dials: an absolute `sse.path`, else the step `target`, else spec `target`.
    pub url: String,
    /// `true` when [`is_loopback_url`] holds for `url` (`canonicalize_ip(ip).is_loopback()` or
    /// `localhost`). Unparseable / templated URLs are never loopback (fail closed).
    pub loopback: bool,
    /// Literal output-token limit of the request (`max_tokens` or a provider equivalent).
    pub max_tokens: Option<u64>,
    /// JSON pointer where `max_tokens` belongs (`.../sse/llm/max_tokens` or `.../sse/json`).
    pub max_tokens_path: String,
}

/// `true` for a step that issues LLM requests: an SSE step under `kind: llm`, or one with
/// `sse.profile`, an `sse.llm` preset or an `sse.agentic_loop`.
fn is_llm_request_step(kind: SpecKind, step: &StepConfig) -> bool {
    step.sse.as_ref().is_some_and(|sse| {
        kind == SpecKind::Llm
            || sse.profile.is_some()
            || sse.llm.is_some()
            || sse.agentic_loop.is_some()
    })
}

/// Every LLM request site of `spec` (all of `setup`, `teardown`, `auth` and scenario steps) with
/// its dial URL, loopback classification and literal `max_tokens`.
#[must_use]
pub fn llm_dial_targets(spec: &Spec) -> Vec<LlmDialTarget> {
    crate::config::all_spec_steps(spec)
        .filter(|(_, step)| is_llm_request_step(spec.kind, step))
        .filter_map(|(path, step)| {
            let sse = step.sse.as_ref()?;
            let url = step_dial_url(spec, step, &sse.path);
            let max_tokens_path = if sse.llm.is_some() {
                format!("{path}/sse/llm/max_tokens")
            } else {
                format!("{path}/sse/json")
            };
            Some(LlmDialTarget {
                loopback: is_loopback_url(url),
                url: url.to_string(),
                max_tokens: step_body(step).as_ref().and_then(request_max_tokens),
                max_tokens_path,
                instance_path: path,
            })
        })
        .collect()
}

/// Pre-flight cost plan: one [`LlmCostRule`] per LLM scenario step, keyed by
/// `(scenario_index, step_index)`.
///
/// Fails with a [`ConfigError`] (exit `3`) when:
/// * a non-loopback step's model has no pricing in spec `pricing`, operator-policy `pricing` or
///   the (empty) built-in table (unknown models fail closed);
/// * a cost cap is active, the run is operator-managed (`--policy` or MCP sandbox), and a step
///   omits a literal `max_tokens` (standalone CLI reserves [`DEFAULT_RESERVATION_MAX_TOKENS`]);
/// * a cost cap is active, the run is operator-managed, and a non-loopback step's model (exact
///   name, else `"*"`) has no operator-policy / built-in price: caller-supplied spec `pricing`
///   alone can never price calls against an operator cap.
///
/// When the run is operator-managed, spec pricing is floored field-wise at the operator /
/// built-in rates so YAML can never under-price tokens against an operator cap.
pub fn plan_llm_costs(
    spec: &Spec,
    effective: &EffectivePolicy,
) -> Result<BTreeMap<(usize, usize), LlmCostRule>, ConfigError> {
    let mut plan = BTreeMap::new();
    let cap_active = effective.max_estimated_cost_usd.is_some();
    for (sc_idx, sc) in spec.scenarios.iter().enumerate() {
        for (st_idx, step) in sc.steps.iter().enumerate() {
            if !is_llm_step(spec.kind, step) {
                continue;
            }
            let Some(sse) = step.sse.as_ref() else {
                continue;
            };
            let path = format!("/scenarios/{sc_idx}/steps/{st_idx}");
            let dial_url = step_dial_url(spec, step, &sse.path);
            let loopback = is_loopback_url(dial_url);
            let body = step_body(step);
            let model = request_model_for_profile(sse.profile, body.as_ref(), &sse.path);

            let spec_price = lookup_pricing(&spec.pricing, model.as_deref());
            let operator_price = lookup_pricing(&effective.pricing, model.as_deref());
            let builtin_price = lookup_pricing(builtin_pricing_table(), model.as_deref());
            let floor = match (operator_price, builtin_price) {
                (Some(o), Some(b)) => Some(o.at_least(b)),
                (o, b) => o.or(b).copied(),
            };
            let pricing = match (spec_price, floor) {
                (Some(s), Some(f)) if effective.operator_managed => s.at_least(&f),
                (Some(s), _) => *s,
                (None, Some(f)) => f,
                (None, None) if loopback => ModelPricing::FREE,
                (None, None) => {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{path}/sse"),
                        message: format!(
                            "no pricing for model '{}' on non-loopback LLM target '{dial_url}': \
                             the built-in pricing table is empty, so add a `pricing:` entry for \
                             this model (or '*') with input_per_1m/output_per_1m",
                            model.as_deref().unwrap_or("<unknown>")
                        ),
                    });
                }
            };

            let literal_max_tokens = body.as_ref().and_then(request_max_tokens);
            if cap_active && literal_max_tokens.is_none() && effective.operator_managed {
                return Err(ConfigError::SemanticValidation {
                    instance_path: if sse.llm.is_some() {
                        format!("{path}/sse/llm/max_tokens")
                    } else {
                        format!("{path}/sse/json")
                    },
                    message: "max_estimated_cost_usd is active under an operator policy / MCP \
                              sandbox: every LLM request must set a literal `max_tokens` (or the \
                              provider equivalent) so its cost can be reserved before dialing"
                        .to_string(),
                });
            }
            // Review round 1: an operator cap is only as strong as its price floor. Under an
            // operator policy / MCP sandbox the spec `pricing` is caller-controlled (a `"*"` entry
            // at `0` would make every reservation and settlement `$0`), and a templated model
            // never matches an exact operator entry. So every non-loopback step needs an operator
            // (or built-in) price for its model, or a `"*"` operator entry.
            if cap_active && effective.operator_managed && !loopback && floor.is_none() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{path}/sse"),
                    message: format!(
                        "max_estimated_cost_usd is enforced by an operator policy / MCP sandbox, \
                         but the operator policy has no `pricing` entry for model '{}' (nor a \
                         '*' entry) on non-loopback LLM target '{dial_url}': spec `pricing` \
                         alone cannot price calls against an operator cap; add the model (or \
                         '*') to the `--policy` file's `pricing`",
                        model.as_deref().unwrap_or("<templated or unknown>")
                    ),
                });
            }
            plan.insert(
                (sc_idx, st_idx),
                LlmCostRule {
                    model,
                    pricing,
                    loopback,
                    fallback_max_tokens: literal_max_tokens
                        .unwrap_or(DEFAULT_RESERVATION_MAX_TOKENS),
                },
            );
        }
    }
    Ok(plan)
}
