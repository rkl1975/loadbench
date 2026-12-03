//! LLM token pricing and the exact-integer nano-USD cost ledger (M6, ADR-0012, #120).
//!
//! Every monetary amount is an integer number of **nano-USD** (`1 USD = 1_000_000_000`), so
//! budgets and spend never drift through floating-point accumulation. USD values only appear at
//! the edges: YAML / CLI input (converted once, rejecting `NaN`/`Inf`/`<= 0`) and report output.
//!
//! * [`ModelPricing`] / [`PricingTable`]: per-model rates in nano-USD per 1M tokens
//!   (`input_per_1m`, `output_per_1m`, `cached_per_1m`, `reasoning_per_1m`). The built-in table
//!   ([`builtin_pricing_table`]) is deliberately **empty** (maintainer decision D4): a
//!   non-loopback LLM target needs YAML `pricing` or operator-policy `pricing`, else the run
//!   fails closed with exit `3`. Loopback targets (local Ollama / vLLM) are `$0`.
//! * [`plan_llm_costs`]: pre-flight validation that resolves a [`LlmCostRule`] for every LLM step.
//! * [`CostLedger`]: the exact-integer 3-phase ledger — (1) [`CostLedger::reserve`] the worst
//!   case before dialing, (2)/(3) [`CostLedger::settle`] the reconciled / aborted-stream cost,
//!   refunding the unused reservation. It is driven exclusively by the LLM choke point
//!   (`engine::llm_exec::run_llm_call`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::config::{ConfigError, LlmProfile, Spec, SpecKind, StepConfig};
use crate::safety::{EffectivePolicy, canonicalize_ip};

/// nano-USD per USD.
pub const NANO_USD_PER_USD: u64 = 1_000_000_000;
/// Rates are quoted per this many tokens.
pub const TOKENS_PER_PRICING_UNIT: u64 = 1_000_000;
/// Output-token reservation used in standalone CLI mode when an LLM request omits `max_tokens`
/// while a cost cap is active (maintainer decision D5).
pub const DEFAULT_RESERVATION_MAX_TOKENS: u64 = 4096;
/// Pricing-table key matching any model without an exact entry.
pub const WILDCARD_MODEL: &str = "*";
/// Largest accepted USD amount for budgets and per-1M rates (keeps nano-USD far below `u64::MAX`).
pub const MAX_USD_AMOUNT: f64 = 1_000_000_000.0;

/// Error converting a USD amount into nano-USD.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CostParseError {
    #[error("amount must be a finite number (got {0})")]
    NotFinite(String),
    #[error("amount must be greater than 0 (got {0})")]
    NotPositive(String),
    #[error("amount must not be negative (got {0})")]
    Negative(String),
    #[error("amount must not exceed {MAX_USD_AMOUNT} USD (got {0})")]
    TooLarge(String),
    #[error("'{0}' is not a number")]
    Unparseable(String),
}

fn usd_to_nano_inner(usd: f64, allow_zero: bool) -> Result<u64, CostParseError> {
    if !usd.is_finite() {
        return Err(CostParseError::NotFinite(usd.to_string()));
    }
    if usd < 0.0 {
        return Err(if allow_zero {
            CostParseError::Negative(usd.to_string())
        } else {
            CostParseError::NotPositive(usd.to_string())
        });
    }
    if usd > MAX_USD_AMOUNT {
        return Err(CostParseError::TooLarge(usd.to_string()));
    }
    // `usd <= 1e9` so the product is `<= 1e18 < u64::MAX`; the cast cannot saturate.
    let nano = (usd * NANO_USD_PER_USD as f64).round() as u64;
    if nano == 0 && !allow_zero {
        return Err(CostParseError::NotPositive(usd.to_string()));
    }
    Ok(nano)
}

/// Convert a cost **budget** in USD into nano-USD, rejecting `NaN`, `Inf`, `<= 0`, amounts
/// that round to zero nano-USD, and amounts above [`MAX_USD_AMOUNT`].
pub fn usd_to_nano(usd: f64) -> Result<u64, CostParseError> {
    usd_to_nano_inner(usd, false)
}

/// Convert a per-1M-token **rate** in USD into nano-USD (`0` allowed; negative/`NaN`/`Inf` rejected).
pub fn rate_usd_to_nano(usd: f64) -> Result<u64, CostParseError> {
    usd_to_nano_inner(usd, true)
}

/// Parse a `--max-cost-usd` CLI value into nano-USD (clap `value_parser`).
pub fn parse_max_cost_usd(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim().trim_start_matches('$');
    let usd: f64 = trimmed
        .parse()
        .map_err(|_| CostParseError::Unparseable(raw.to_string()).to_string())?;
    usd_to_nano(usd).map_err(|e| e.to_string())
}

/// nano-USD as (display-only) USD.
#[must_use]
pub fn nano_to_usd(nano: u64) -> f64 {
    nano as f64 / NANO_USD_PER_USD as f64
}

/// `serde` adapter: an optional positive USD budget in YAML/JSON <-> `Option<u64>` nano-USD.
pub mod serde_budget_usd {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(nano) => s.serialize_some(&super::nano_to_usd(*nano)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        Option::<f64>::deserialize(d)?
            .map(|usd| super::usd_to_nano(usd).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// `serde` adapter: a non-negative USD per-1M-token rate <-> `u64` nano-USD.
pub mod serde_rate_usd {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_f64(super::nano_to_usd(*value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        super::rate_usd_to_nano(f64::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// `serde` adapter: an optional non-negative USD per-1M-token rate <-> `Option<u64>` nano-USD.
pub mod serde_rate_usd_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(nano) => s.serialize_some(&super::nano_to_usd(*nano)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        Option::<f64>::deserialize(d)?
            .map(|usd| super::rate_usd_to_nano(usd).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Token prices for one model, stored as nano-USD per 1M tokens.
///
/// YAML values are USD per 1M tokens (`input_per_1m: 3.0`). `cached_per_1m` defaults to
/// `input_per_1m`; `reasoning_per_1m` defaults to `output_per_1m`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPricing {
    #[serde(with = "serde_rate_usd")]
    pub input_per_1m: u64,
    #[serde(with = "serde_rate_usd")]
    pub output_per_1m: u64,
    #[serde(
        default,
        with = "serde_rate_usd_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub cached_per_1m: Option<u64>,
    #[serde(
        default,
        with = "serde_rate_usd_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub reasoning_per_1m: Option<u64>,
}

/// Token counts charged for one LLM call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChargedTokens {
    /// Prompt tokens, **including** `cached`.
    pub prompt: u64,
    /// Prompt tokens served from the provider cache.
    pub cached: u64,
    /// Completion tokens, **including** `reasoning`.
    pub completion: u64,
    /// Hidden reasoning tokens.
    pub reasoning: u64,
}

fn mul_div_ceil(sum: u128) -> u64 {
    let unit = u128::from(TOKENS_PER_PRICING_UNIT);
    u64::try_from(sum.div_ceil(unit)).unwrap_or(u64::MAX)
}

impl ModelPricing {
    /// All-zero pricing (loopback targets).
    pub const FREE: Self = Self {
        input_per_1m: 0,
        output_per_1m: 0,
        cached_per_1m: None,
        reasoning_per_1m: None,
    };

    /// Effective cached-prompt rate (defaults to `input_per_1m`).
    #[must_use]
    pub fn cached_rate(&self) -> u64 {
        self.cached_per_1m.unwrap_or(self.input_per_1m)
    }

    /// Effective reasoning rate (defaults to `output_per_1m`).
    #[must_use]
    pub fn reasoning_rate(&self) -> u64 {
        self.reasoning_per_1m.unwrap_or(self.output_per_1m)
    }

    /// Field-wise maximum of `self` and `floor`: spec pricing can never price a token below an
    /// operator / built-in floor.
    #[must_use]
    pub fn at_least(&self, floor: &Self) -> Self {
        let opt = |a: Option<u64>, a_eff: u64, b: Option<u64>, b_eff: u64| {
            if a.is_none() && b.is_none() {
                None
            } else {
                Some(a_eff.max(b_eff))
            }
        };
        Self {
            input_per_1m: self.input_per_1m.max(floor.input_per_1m),
            output_per_1m: self.output_per_1m.max(floor.output_per_1m),
            cached_per_1m: opt(
                self.cached_per_1m,
                self.cached_rate(),
                floor.cached_per_1m,
                floor.cached_rate(),
            ),
            reasoning_per_1m: opt(
                self.reasoning_per_1m,
                self.reasoning_rate(),
                floor.reasoning_per_1m,
                floor.reasoning_rate(),
            ),
        }
    }

    /// Exact cost of `tokens` in nano-USD, rounded up to the next nano-USD.
    #[must_use]
    pub fn cost_nano(&self, tokens: ChargedTokens) -> u64 {
        let cached = tokens.cached.min(tokens.prompt);
        let reasoning = tokens.reasoning.min(tokens.completion);
        let sum = u128::from(tokens.prompt - cached) * u128::from(self.input_per_1m)
            + u128::from(cached) * u128::from(self.cached_rate())
            + u128::from(tokens.completion - reasoning) * u128::from(self.output_per_1m)
            + u128::from(reasoning) * u128::from(self.reasoning_rate());
        mul_div_ceil(sum)
    }

    /// Worst-case pre-flight reservation:
    /// `prompt_est * max(input, cached) + max_tokens * max(output, reasoning)`.
    #[must_use]
    pub fn reservation_nano(&self, prompt_est: u64, max_tokens: u64) -> u64 {
        let in_rate = self.input_per_1m.max(self.cached_rate());
        let out_rate = self.output_per_1m.max(self.reasoning_rate());
        mul_div_ceil(
            u128::from(prompt_est) * u128::from(in_rate)
                + u128::from(max_tokens) * u128::from(out_rate),
        )
    }

    /// Settlement for an aborted / timed-out / cancelled stream: the prompt plus every emitted
    /// output token (`char/4` estimate) charged at `max(output, reasoning)`.
    #[must_use]
    pub fn aborted_cost_nano(&self, prompt: u64, cached: u64, output_tokens: u64) -> u64 {
        let cached = cached.min(prompt);
        let out_rate = self.output_per_1m.max(self.reasoning_rate());
        mul_div_ceil(
            u128::from(prompt - cached) * u128::from(self.input_per_1m)
                + u128::from(cached) * u128::from(self.cached_rate())
                + u128::from(output_tokens) * u128::from(out_rate),
        )
    }
}

/// Model name -> [`ModelPricing`]; the [`WILDCARD_MODEL`] key (`"*"`) matches any model.
pub type PricingTable = BTreeMap<String, ModelPricing>;

static BUILTIN_PRICING: PricingTable = BTreeMap::new();

/// Built-in pricing floors. **Empty** by design (maintainer decision D4) so the binary never
/// carries stale provider prices; configure YAML or operator-policy `pricing` instead.
#[must_use]
pub fn builtin_pricing_table() -> &'static PricingTable {
    &BUILTIN_PRICING
}

/// Look `model` up in `table`, falling back to the `"*"` wildcard entry.
#[must_use]
pub fn lookup_pricing<'a>(
    table: &'a PricingTable,
    model: Option<&str>,
) -> Option<&'a ModelPricing> {
    model
        .and_then(|m| table.get(m))
        .or_else(|| table.get(WILDCARD_MODEL))
}

/// Field-wise maximum of two pricing-floor tables, preserving lookup semantics: for every model
/// `m`, `lookup_pricing(&merged, m)` is the field-wise max of `lookup_pricing(a, m)` and
/// `lookup_pricing(b, m)` (each falling back to its own `"*"` entry). Used to combine a cluster
/// coordinator's operator pricing with a worker's local `--policy` pricing.
#[must_use]
pub fn merge_pricing_floors(a: &PricingTable, b: &PricingTable) -> PricingTable {
    let mut merged = PricingTable::new();
    for key in a.keys().chain(b.keys()) {
        if merged.contains_key(key) {
            continue;
        }
        let model = (key != WILDCARD_MODEL).then_some(key.as_str());
        let value = match (lookup_pricing(a, model), lookup_pricing(b, model)) {
            (Some(x), Some(y)) => x.at_least(y),
            (Some(x), None) | (None, Some(x)) => *x,
            (None, None) => continue,
        };
        merged.insert(key.clone(), value);
    }
    merged
}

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
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => canonicalize_ip(ip.into()).is_loopback(),
        Some(url::Host::Ipv6(ip)) => canonicalize_ip(ip.into()).is_loopback(),
        None => false,
    }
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
///   the (empty) built-in table — unknown models fail closed;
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

/// A successful [`CostLedger::reserve`]: the amount held against the cap until settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a reservation must be settled"]
pub struct CostReservation {
    pub nano_usd: u64,
}

/// [`CostLedger::reserve`] refused the call: the cap would be exceeded (or already tripped).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error(
    "LLM cost cap reached: reserving {requested_nano_usd} nano-USD would exceed the {cap_nano_usd} nano-USD budget"
)]
pub struct BudgetExhausted {
    pub requested_nano_usd: u64,
    pub cap_nano_usd: u64,
    /// `true` when settled spend plus this request still fits the cap and only other calls'
    /// outstanding worst-case reservations block it. The breaker is **not** tripped: the caller
    /// should wait for in-flight calls to settle and retry.
    pub in_flight: bool,
}

#[derive(Debug, Default)]
struct CostLedgerState {
    /// Settled (reconciled) spend only.
    spent: u64,
    /// Outstanding reservations.
    reserved: u64,
    calls_settled: u64,
    reservations_denied: u64,
    tripped: bool,
}

/// Exact-integer nano-USD 3-phase cost ledger shared by every LLM call of a run
/// (and across `run --repeat` iterations).
#[derive(Debug, Default)]
pub struct CostLedger {
    cap: Option<u64>,
    state: Mutex<CostLedgerState>,
}

impl CostLedger {
    /// New ledger enforcing `cap_nano_usd` (`None` = track spend only).
    #[must_use]
    pub fn new(cap_nano_usd: Option<u64>) -> Self {
        Self {
            cap: cap_nano_usd,
            state: Mutex::new(CostLedgerState::default()),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, CostLedgerState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Configured cap in nano-USD.
    #[must_use]
    pub fn cap(&self) -> Option<u64> {
        self.cap
    }

    /// `true` once the budget is exhausted (settled spend alone cannot fit a requested
    /// reservation, or settled spend reached the cap).
    #[must_use]
    pub fn is_tripped(&self) -> bool {
        self.lock_state().tripped
    }

    /// Phase 1: atomically reserve `nano_usd` before dialing.
    ///
    /// Fails when `committed + nano_usd` (settled spend plus every outstanding reservation)
    /// would exceed the cap or the breaker has already tripped. The breaker trips only when
    /// **settled** spend alone cannot fit the request (`spent + nano_usd > cap`); a refusal caused
    /// purely by other calls' in-flight worst-case reservations returns
    /// [`BudgetExhausted::in_flight`] without tripping, so concurrent VUs back off instead of
    /// stopping the run while real spend is still far below the cap.
    pub fn reserve(&self, nano_usd: u64) -> Result<CostReservation, BudgetExhausted> {
        let mut s = self.lock_state();
        let Some(cap) = self.cap else {
            s.reserved = s.reserved.saturating_add(nano_usd);
            return Ok(CostReservation { nano_usd });
        };
        if s.tripped {
            s.reservations_denied += 1;
            return Err(BudgetExhausted {
                requested_nano_usd: nano_usd,
                cap_nano_usd: cap,
                in_flight: false,
            });
        }
        let committed = s.spent.saturating_add(s.reserved);
        if committed.checked_add(nano_usd).is_some_and(|n| n <= cap) {
            s.reserved += nano_usd;
            return Ok(CostReservation { nano_usd });
        }
        if s.spent.checked_add(nano_usd).is_some_and(|n| n <= cap) {
            return Err(BudgetExhausted {
                requested_nano_usd: nano_usd,
                cap_nano_usd: cap,
                in_flight: true,
            });
        }
        s.reservations_denied += 1;
        s.tripped = true;
        Err(BudgetExhausted {
            requested_nano_usd: nano_usd,
            cap_nano_usd: cap,
            in_flight: false,
        })
    }

    /// Budget still available (`cap - committed`), or `None` without a cap.
    #[must_use]
    pub fn remaining(&self) -> Option<u64> {
        self.cap.map(|cap| {
            let s = self.lock_state();
            cap.saturating_sub(s.spent.saturating_add(s.reserved))
        })
    }

    /// Atomically reserve `min(max_nano_usd, cap - committed)` — the largest grant that still fits
    /// the cap (#181: an MCP session hands each `run_test` / `find_limit` a slice of its remaining
    /// `--max-cost-usd` budget). Without a cap the full `max_nano_usd` is reserved. Fails (without
    /// tripping the breaker) when nothing is left or the breaker has already tripped.
    pub fn reserve_up_to(&self, max_nano_usd: u64) -> Result<CostReservation, BudgetExhausted> {
        let mut s = self.lock_state();
        let Some(cap) = self.cap else {
            s.reserved = s.reserved.saturating_add(max_nano_usd);
            return Ok(CostReservation {
                nano_usd: max_nano_usd,
            });
        };
        if s.tripped {
            s.reservations_denied += 1;
            return Err(BudgetExhausted {
                requested_nano_usd: max_nano_usd,
                cap_nano_usd: cap,
                in_flight: false,
            });
        }
        let committed = s.spent.saturating_add(s.reserved);
        let grant = cap.saturating_sub(committed).min(max_nano_usd);
        if grant > 0 {
            s.reserved += grant;
            Ok(CostReservation { nano_usd: grant })
        } else {
            s.reservations_denied += 1;
            Err(BudgetExhausted {
                requested_nano_usd: max_nano_usd,
                cap_nano_usd: cap,
                in_flight: false,
            })
        }
    }

    /// Phases 2 and 3: replace `reservation` with the reconciled `actual_nano_usd` (refunding any
    /// unused part). Returns `true` if this settlement tripped the breaker: **settled** spend
    /// (not other calls' outstanding reservations) reached a non-zero cap. A `$0` settlement
    /// never trips, so loopback calls keep running under a `Some(0)` cluster shard.
    pub fn settle(&self, reservation: CostReservation, actual_nano_usd: u64) -> bool {
        let mut s = self.lock_state();
        s.reserved = s.reserved.saturating_sub(reservation.nano_usd);
        s.spent = s.spent.saturating_add(actual_nano_usd);
        s.calls_settled += 1;
        match self.cap {
            Some(cap) if s.spent > 0 && s.spent >= cap => !std::mem::replace(&mut s.tripped, true),
            _ => false,
        }
    }

    /// Plain-value snapshot for reports.
    #[must_use]
    pub fn snapshot(&self) -> LlmCostSummary {
        let s = self.lock_state();
        LlmCostSummary {
            estimated_cost_nano_usd: s.spent,
            estimated_cost_usd: nano_to_usd(s.spent),
            max_estimated_cost_nano_usd: self.cap,
            max_estimated_cost_usd: self.cap.map(nano_to_usd),
            reserved_nano_usd: s.reserved,
            calls_settled: s.calls_settled,
            reservations_denied: s.reservations_denied,
            budget_exhausted: s.tripped,
        }
    }
}

/// Estimated LLM spend recorded in run summaries / `RunReport` (`summary.llm_cost`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LlmCostSummary {
    /// Settled estimated spend, exact integer nano-USD.
    pub estimated_cost_nano_usd: u64,
    /// `estimated_cost_nano_usd` in USD (display only).
    pub estimated_cost_usd: f64,
    /// Effective cap (`--max-cost-usd` / `max_estimated_cost_usd`), nano-USD.
    #[serde(default)]
    pub max_estimated_cost_nano_usd: Option<u64>,
    /// Effective cap in USD (display only).
    #[serde(default)]
    pub max_estimated_cost_usd: Option<f64>,
    /// Reservations still outstanding when the snapshot was taken.
    #[serde(default)]
    pub reserved_nano_usd: u64,
    /// LLM calls settled against the ledger.
    #[serde(default)]
    pub calls_settled: u64,
    /// Calls refused before dialing because the reservation would exceed the cap.
    #[serde(default)]
    pub reservations_denied: u64,
    /// `true` when the cost circuit breaker stopped the run (exit `2`).
    #[serde(default)]
    pub budget_exhausted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn price(input: f64, output: f64) -> ModelPricing {
        ModelPricing {
            input_per_1m: rate_usd_to_nano(input).unwrap(),
            output_per_1m: rate_usd_to_nano(output).unwrap(),
            cached_per_1m: None,
            reasoning_per_1m: None,
        }
    }

    #[test]
    fn usd_conversion_rejects_nan_inf_and_non_positive() {
        assert_eq!(usd_to_nano(1.0), Ok(NANO_USD_PER_USD));
        assert_eq!(usd_to_nano(0.25), Ok(250_000_000));
        assert_eq!(usd_to_nano(0.000_000_001), Ok(1));
        assert!(matches!(
            usd_to_nano(f64::NAN),
            Err(CostParseError::NotFinite(_))
        ));
        assert!(matches!(
            usd_to_nano(f64::INFINITY),
            Err(CostParseError::NotFinite(_))
        ));
        assert!(matches!(
            usd_to_nano(f64::NEG_INFINITY),
            Err(CostParseError::NotFinite(_))
        ));
        assert!(matches!(
            usd_to_nano(0.0),
            Err(CostParseError::NotPositive(_))
        ));
        assert!(matches!(
            usd_to_nano(-1.0),
            Err(CostParseError::NotPositive(_))
        ));
        assert!(matches!(
            usd_to_nano(1e-12),
            Err(CostParseError::NotPositive(_))
        ));
        assert!(matches!(usd_to_nano(2e9), Err(CostParseError::TooLarge(_))));
        assert_eq!(rate_usd_to_nano(0.0), Ok(0));
        assert!(matches!(
            rate_usd_to_nano(-0.5),
            Err(CostParseError::Negative(_))
        ));
    }

    #[test]
    fn cli_parser_accepts_dollar_prefix_and_rejects_garbage() {
        assert_eq!(parse_max_cost_usd("5"), Ok(5 * NANO_USD_PER_USD));
        assert_eq!(parse_max_cost_usd("$0.5"), Ok(NANO_USD_PER_USD / 2));
        assert!(parse_max_cost_usd("NaN").is_err());
        assert!(parse_max_cost_usd("inf").is_err());
        assert!(parse_max_cost_usd("0").is_err());
        assert!(parse_max_cost_usd("-3").is_err());
        assert!(parse_max_cost_usd("five").is_err());
    }

    #[test]
    fn serde_budget_round_trips_and_rejects_invalid() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct W {
            #[serde(default, with = "serde_budget_usd")]
            cap: Option<u64>,
        }
        let w: W = serde_json::from_str(r#"{"cap": 2.5}"#).unwrap();
        assert_eq!(w.cap, Some(2_500_000_000));
        let back: W = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
        assert_eq!(back, w);
        let w: W = serde_json::from_str(r#"{"cap": 3}"#).unwrap();
        assert_eq!(w.cap, Some(3 * NANO_USD_PER_USD));
        assert!(serde_json::from_str::<W>(r#"{"cap": 0}"#).is_err());
        assert!(serde_json::from_str::<W>(r#"{"cap": -1}"#).is_err());
        assert_eq!(serde_json::from_str::<W>("{}").unwrap().cap, None);
    }

    #[test]
    fn pricing_cost_is_exact_integer_and_rounds_up() {
        let p = ModelPricing {
            input_per_1m: rate_usd_to_nano(3.0).unwrap(),
            output_per_1m: rate_usd_to_nano(15.0).unwrap(),
            cached_per_1m: Some(rate_usd_to_nano(0.3).unwrap()),
            reasoning_per_1m: Some(rate_usd_to_nano(20.0).unwrap()),
        };
        // 1M uncached prompt tokens = $3 exactly.
        let c = p.cost_nano(ChargedTokens {
            prompt: 1_000_000,
            ..ChargedTokens::default()
        });
        assert_eq!(c, 3 * NANO_USD_PER_USD);
        // $3 / 1M tokens = 3000 nano-USD per token. prompt 100 (40 cached), completion 50
        // (10 reasoning) -> 60 input + 40 cached + 40 output + 10 reasoning tokens.
        let c = p.cost_nano(ChargedTokens {
            prompt: 100,
            cached: 40,
            completion: 50,
            reasoning: 10,
        });
        assert_eq!(c, 60 * 3000 + 40 * 300 + 40 * 15_000 + 10 * 20_000);
        // A single token at $0.000001/1M rounds up to 1 nano-USD.
        let tiny = ModelPricing {
            input_per_1m: 1,
            ..ModelPricing::FREE
        };
        assert_eq!(
            tiny.cost_nano(ChargedTokens {
                prompt: 1,
                ..ChargedTokens::default()
            }),
            1
        );
        // Cached/reasoning greater than totals are clamped.
        assert_eq!(
            p.cost_nano(ChargedTokens {
                prompt: 1,
                cached: 5,
                completion: 1,
                reasoning: 9,
            }),
            300 + 20_000
        );
    }

    #[test]
    fn reservation_uses_worst_case_rates() {
        let p = ModelPricing {
            input_per_1m: 2_000,
            output_per_1m: 10_000,
            cached_per_1m: None,
            reasoning_per_1m: Some(30_000),
        };
        // ceil((1000*2000 + 500*30000) / 1e6) = ceil(17_000_000/1e6) = 17
        assert_eq!(p.reservation_nano(1000, 500), 17);
        assert_eq!(p.aborted_cost_nano(1000, 0, 500), 17);
        assert_eq!(ModelPricing::FREE.reservation_nano(1_000_000, 1_000_000), 0);
    }

    #[test]
    fn at_least_floors_every_rate() {
        let spec = ModelPricing {
            input_per_1m: 1,
            output_per_1m: 50,
            cached_per_1m: Some(1),
            reasoning_per_1m: None,
        };
        let floor = ModelPricing {
            input_per_1m: 10,
            output_per_1m: 20,
            cached_per_1m: None,
            reasoning_per_1m: Some(100),
        };
        let eff = spec.at_least(&floor);
        assert_eq!(eff.input_per_1m, 10);
        assert_eq!(eff.output_per_1m, 50);
        assert_eq!(eff.cached_per_1m, Some(10));
        assert_eq!(eff.reasoning_per_1m, Some(100));
        assert_eq!(price(1.0, 2.0).at_least(&price(0.5, 0.5)), price(1.0, 2.0));
    }

    #[test]
    fn pricing_yaml_shape_deserializes_and_rejects_unknown_fields() {
        let p: ModelPricing = serde_json::from_value(serde_json::json!({
            "input_per_1m": 3, "output_per_1m": 15.5, "cached_per_1m": 0.3, "reasoning_per_1m": 15.5
        }))
        .unwrap();
        assert_eq!(p.input_per_1m, 3_000_000_000);
        assert_eq!(p.output_per_1m, 15_500_000_000);
        assert_eq!(p.cached_per_1m, Some(300_000_000));
        assert!(
            serde_json::from_value::<ModelPricing>(serde_json::json!({
                "input_per_1m": 1, "output_per_1m": 1, "bogus": 1
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ModelPricing>(serde_json::json!({
                "input_per_1m": -1, "output_per_1m": 1
            }))
            .is_err()
        );
    }

    #[test]
    fn lookup_prefers_exact_then_wildcard() {
        let mut t = PricingTable::new();
        t.insert("a".into(), price(1.0, 1.0));
        assert_eq!(lookup_pricing(&t, Some("a")), Some(&price(1.0, 1.0)));
        assert_eq!(lookup_pricing(&t, Some("b")), None);
        assert_eq!(lookup_pricing(&t, None), None);
        t.insert("*".into(), price(2.0, 2.0));
        assert_eq!(lookup_pricing(&t, Some("b")), Some(&price(2.0, 2.0)));
        assert_eq!(lookup_pricing(&t, None), Some(&price(2.0, 2.0)));
        assert!(builtin_pricing_table().is_empty());
    }

    #[test]
    fn merged_pricing_floors_take_the_fieldwise_max_per_lookup() {
        let mut local = PricingTable::new();
        local.insert("m1".into(), price(1.0, 9.0));
        local.insert("*".into(), price(0.5, 0.5));
        let mut coord = PricingTable::new();
        coord.insert("*".into(), price(4.0, 4.0));
        coord.insert("m2".into(), price(2.0, 2.0));
        let m = merge_pricing_floors(&local, &coord);
        // m1: local exact (1, 9) vs coordinator wildcard (4, 4).
        assert_eq!(lookup_pricing(&m, Some("m1")), Some(&price(4.0, 9.0)));
        // m2: local wildcard (0.5, 0.5) vs coordinator exact (2, 2).
        assert_eq!(lookup_pricing(&m, Some("m2")), Some(&price(2.0, 2.0)));
        // Anything else: both wildcards.
        assert_eq!(lookup_pricing(&m, Some("zz")), Some(&price(4.0, 4.0)));
        assert_eq!(lookup_pricing(&m, None), Some(&price(4.0, 4.0)));
        // Merging with an empty table is the identity.
        assert_eq!(merge_pricing_floors(&coord, &PricingTable::new()), coord);
        assert_eq!(merge_pricing_floors(&PricingTable::new(), &coord), coord);
    }

    #[test]
    fn request_helpers_extract_model_and_max_tokens() {
        let body = serde_json::json!({"model": "m-1", "max_tokens": 64});
        assert_eq!(request_model(Some(&body), "/v1/chat"), Some("m-1".into()));
        assert_eq!(request_max_tokens(&body), Some(64));
        let body = serde_json::json!({"model": "{{model}}", "max_completion_tokens": "128"});
        assert_eq!(request_model(Some(&body), "/v1/chat"), None);
        assert_eq!(request_max_tokens(&body), Some(128));
        let gem = serde_json::json!({"generationConfig": {"maxOutputTokens": 10}});
        assert_eq!(request_max_tokens(&gem), Some(10));
        assert_eq!(
            request_model(
                Some(&gem),
                "/v1beta/models/gemini-x:streamGenerateContent?alt=sse"
            ),
            Some("gemini-x".into())
        );
        assert_eq!(request_model(None, "/generate_stream"), None);
        assert_eq!(
            request_max_tokens(&serde_json::json!({"max_tokens": "{{n}}"})),
            None
        );
    }

    /// Review round 2, findings 2 and 8: a small decoy limit at a higher-priority pointer must
    /// not shrink the reservation below the limit the server may actually honour.
    #[test]
    fn request_max_tokens_takes_the_largest_present_limit_and_fails_closed() {
        let decoys = [
            serde_json::json!({"model": "m", "max_completion_tokens": 1, "max_tokens": 100000}),
            serde_json::json!({"max_tokens": 1, "options": {"num_predict": 100000}}),
            serde_json::json!({"max_tokens": 1, "parameters": {"max_new_tokens": 100000}}),
            serde_json::json!({"max_tokens": "1", "generationConfig": {"maxOutputTokens": 100000}}),
        ];
        for body in &decoys {
            assert_eq!(request_max_tokens(body), Some(100_000), "{body}");
        }
        // Any unreadable / negative / templated pointer next to a decoy: unbounded (None).
        for body in [
            serde_json::json!({"max_tokens": 1, "options": {"num_predict": -1}}),
            serde_json::json!({"max_tokens": 1, "max_new_tokens": "{{n}}"}),
            serde_json::json!({"max_completion_tokens": 1, "max_tokens": null}),
            serde_json::json!({"max_tokens": 1.5}),
        ] {
            assert_eq!(request_max_tokens(&body), None, "{body}");
        }
        // The runtime reservation follows the largest limit too.
        let rule = LlmCostRule {
            model: Some("m".into()),
            pricing: ModelPricing::FREE,
            loopback: false,
            fallback_max_tokens: 7,
        };
        let body = br#"{"max_tokens": 1, "options": {"num_predict": 100000}}"#;
        assert_eq!(rule.max_tokens_for(Some(body)), 100_000);
        let body = br#"{"max_tokens": 1, "options": {"num_predict": -1}}"#;
        assert_eq!(rule.max_tokens_for(Some(body)), 7, "unbounded -> fallback");
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_url("http://127.0.0.1:11434"));
        assert!(is_loopback_url("http://localhost:8000/v1"));
        assert!(is_loopback_url("http://[::1]:8000"));
        assert!(is_loopback_url("http://[::ffff:127.0.0.1]:8000"));
        assert!(!is_loopback_url("https://llm.example.com"));
        assert!(!is_loopback_url("http://10.0.0.1"));
        assert!(!is_loopback_url("not a url"));
        // `{`/`}` are legal WHATWG domain code points: templated hosts must fail closed.
        assert!(!is_loopback_url("http://{{h}}.localhost:8000"));
        assert!(!is_loopback_url("http://127.0.0.1:8000/${PATH}"));
    }

    #[cfg(feature = "llm")]
    mod plan {
        use super::super::*;
        use crate::config::{EnvOptions, ProcessEnv, validate_str_with_env};

        fn spec(kind: &str, target: &str, extra: &str, steps: &str) -> Spec {
            let yaml = format!(
                "version: \"1\"\nkind: \"{kind}\"\ntarget: \"{target}\"\n{extra}phases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n{steps}"
            );
            validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
                .unwrap()
                .spec
                .unwrap()
        }

        const STEP_NO_MAX: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"m1\", stream: true }\n";
        const STEP_MAX: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"m1\", max_tokens: 64 }\n";
        const PRICING: &str =
            "pricing:\n  m1: { input_per_1m: 1, output_per_1m: 2, reasoning_per_1m: 3 }\n";

        fn standalone(cap: Option<u64>) -> EffectivePolicy {
            EffectivePolicy {
                max_estimated_cost_usd: cap,
                ..Default::default()
            }
        }

        /// Operator `"*"` entry at `$0`: satisfies the operator-pricing requirement without
        /// raising any spec rate.
        fn free_floor() -> PricingTable {
            let mut t = PricingTable::new();
            t.insert(WILDCARD_MODEL.into(), ModelPricing::FREE);
            t
        }

        fn managed(cap: Option<u64>, pricing: PricingTable) -> EffectivePolicy {
            EffectivePolicy {
                max_estimated_cost_usd: cap,
                pricing,
                operator_managed: true,
                ..Default::default()
            }
        }

        #[test]
        fn llm_dial_targets_cover_profiles_step_targets_and_absolute_paths() {
            let s = spec("llm", "https://llm.example.com", "", STEP_MAX);
            let t = llm_dial_targets(&s);
            assert_eq!(t.len(), 1);
            assert_eq!(t[0].instance_path, "/scenarios/0/steps/0");
            assert_eq!(t[0].url, "https://llm.example.com");
            assert!(!t[0].loopback);
            assert_eq!(t[0].max_tokens, Some(64));
            assert_eq!(t[0].max_tokens_path, "/scenarios/0/steps/0/sse/json");

            let s = spec("llm", "http://127.0.0.1:11434", "", STEP_NO_MAX);
            let t = llm_dial_targets(&s);
            assert!(t[0].loopback);
            assert_eq!(t[0].max_tokens, None);

            // `kind: mixed`: only steps with an LLM marker count; per-step target and absolute
            // `sse.path` decide the dial URL.
            let steps = "      - get: \"/plain\"\n      - sse:\n          path: \"/events\"\n      - target: \"https://api.example.com\"\n        sse:\n          method: \"POST\"\n          path: \"/v1/messages\"\n          profile: \"anthropic_messages\"\n          json: { model: \"m1\", max_tokens: 8 }\n      - sse:\n          method: \"POST\"\n          path: \"https://other.example.com/v1/chat/completions\"\n          profile: \"openai_chat\"\n          json: { model: \"m1\" }\n";
            let s = spec("mixed", "http://127.0.0.1:9", "", steps);
            let t = llm_dial_targets(&s);
            assert_eq!(t.len(), 2, "{t:?}");
            assert_eq!(t[0].instance_path, "/scenarios/0/steps/2");
            assert_eq!(t[0].url, "https://api.example.com");
            assert_eq!(t[0].max_tokens, Some(8));
            assert_eq!(t[1].instance_path, "/scenarios/0/steps/3");
            assert_eq!(t[1].url, "https://other.example.com/v1/chat/completions");
            assert!(!t[1].loopback);
            assert_eq!(t[1].max_tokens, None);
        }

        #[test]
        fn unknown_non_loopback_model_fails_closed() {
            let s = spec("llm", "https://llm.example.com", "", STEP_NO_MAX);
            let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
            let msg = err.to_string();
            assert!(
                matches!(err, ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/scenarios/0/steps/0/sse"),
                "{msg}"
            );
            // A wildcard spec entry or an operator-policy entry prices it.
            let s = spec(
                "llm",
                "https://llm.example.com",
                "pricing:\n  \"*\": { input_per_1m: 1, output_per_1m: 1 }\n",
                STEP_NO_MAX,
            );
            assert!(plan_llm_costs(&s, &standalone(None)).is_ok());
            let s = spec("llm", "https://llm.example.com", "", STEP_NO_MAX);
            let mut op = PricingTable::new();
            op.insert("m1".into(), ModelPricing::FREE);
            assert!(plan_llm_costs(&s, &managed(None, op)).is_ok());
        }

        #[test]
        fn loopback_targets_are_free_without_pricing() {
            let s = spec("llm", "http://127.0.0.1:11434", "", STEP_NO_MAX);
            let plan = plan_llm_costs(&s, &standalone(None)).unwrap();
            let rule = &plan[&(0, 0)];
            assert!(rule.loopback);
            assert_eq!(rule.pricing, ModelPricing::FREE);
            assert_eq!(rule.model.as_deref(), Some("m1"));
            let s = spec("llm", "http://localhost:8000", PRICING, STEP_MAX);
            let rule = plan_llm_costs(&s, &standalone(None)).unwrap()[&(0, 0)].clone();
            assert_eq!(
                rule.pricing.output_per_1m, 2_000_000_000,
                "explicit pricing wins"
            );
        }

        #[test]
        fn missing_max_tokens_fails_only_when_operator_managed_with_a_cap() {
            let s = spec("llm", "https://llm.example.com", PRICING, STEP_NO_MAX);
            let err = plan_llm_costs(&s, &managed(Some(1), PricingTable::new())).unwrap_err();
            assert!(
                matches!(err, ConfigError::SemanticValidation { ref instance_path, ref message }
                    if instance_path == "/scenarios/0/steps/0/sse/json" && message.contains("max_tokens")),
                "{err:?}"
            );
            // Standalone CLI: reserve the conservative default.
            let rule = plan_llm_costs(&s, &standalone(Some(1))).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.fallback_max_tokens, DEFAULT_RESERVATION_MAX_TOKENS);
            // No cap: nothing to reserve against, so no error even when operator-managed.
            assert!(plan_llm_costs(&s, &managed(None, PricingTable::new())).is_ok());
            // Literal max_tokens satisfies the strict rule and becomes the fallback (an
            // operator `"*"` price is required under an operator cap, see
            // `operator_cap_requires_operator_pricing`).
            let s = spec("llm", "https://llm.example.com", PRICING, STEP_MAX);
            let rule =
                plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.fallback_max_tokens, 64);
        }

        /// Review round 2, findings 2 and 8: a decoy `max_tokens: 1` next to a larger provider
        /// field reserves the larger limit, and an unbounded (`-1`) field next to a decoy no
        /// longer satisfies the operator-cap literal-`max_tokens` rule.
        #[test]
        fn decoy_max_tokens_cannot_shrink_the_plan() {
            const DECOY: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"m1\", max_tokens: 1, options: { num_predict: 100000 } }\n";
            const UNBOUNDED: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"m1\", max_tokens: 1, options: { num_predict: -1 } }\n";
            let s = spec("llm", "https://llm.example.com", PRICING, DECOY);
            let rule =
                plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.fallback_max_tokens, 100_000);
            assert_eq!(llm_dial_targets(&s)[0].max_tokens, Some(100_000));
            let s = spec("llm", "https://llm.example.com", PRICING, UNBOUNDED);
            let err = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap_err();
            assert!(err.to_string().contains("max_tokens"), "{err}");
            assert_eq!(llm_dial_targets(&s)[0].max_tokens, None);
            let rule = plan_llm_costs(&s, &standalone(Some(1))).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.fallback_max_tokens, DEFAULT_RESERVATION_MAX_TOKENS);
        }

        /// M6 integration: `sse.llm` presets (#116) are priced from `sse.llm.model` /
        /// `sse.llm.max_tokens` (there is no static `sse.json` body to read).
        #[test]
        fn sse_llm_preset_model_and_max_tokens_drive_the_cost_plan() {
            const PRESET: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          llm: { model: \"m1\", prompt: \"hi\", max_tokens: 48 }\n";
            const PRESET_NO_MAX: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          llm: { model: \"unpriced\", prompt: \"hi\" }\n";
            let s = spec("llm", "https://llm.example.com", PRICING, PRESET);
            let rule =
                plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.model.as_deref(), Some("m1"));
            assert_eq!(rule.pricing.output_per_1m, 2_000_000_000);
            assert_eq!(rule.fallback_max_tokens, 48);
            // An unpriced preset model fails closed on a non-loopback target.
            let s = spec("llm", "https://llm.example.com", "", PRESET_NO_MAX);
            let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
            assert!(err.to_string().contains("unpriced"), "{err}");
            // Operator-managed cap without `sse.llm.max_tokens` points at the preset field.
            let s = spec(
                "llm",
                "https://llm.example.com",
                "pricing:\n  unpriced: { input_per_1m: 1, output_per_1m: 1 }\n",
                PRESET_NO_MAX,
            );
            let err = plan_llm_costs(&s, &managed(Some(1), PricingTable::new())).unwrap_err();
            assert!(
                matches!(err, ConfigError::SemanticValidation { ref instance_path, .. }
                    if instance_path == "/scenarios/0/steps/0/sse/llm/max_tokens"),
                "{err:?}"
            );
        }

        #[test]
        fn spec_pricing_cannot_undercut_operator_floor() {
            let s = spec("llm", "https://llm.example.com", PRICING, STEP_MAX);
            let mut floor = PricingTable::new();
            floor.insert(
                "*".into(),
                ModelPricing {
                    input_per_1m: 5_000_000_000,
                    output_per_1m: 1,
                    cached_per_1m: None,
                    reasoning_per_1m: None,
                },
            );
            let rule =
                plan_llm_costs(&s, &managed(Some(10), floor.clone())).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.pricing.input_per_1m, 5_000_000_000, "floored");
            assert_eq!(
                rule.pricing.output_per_1m, 2_000_000_000,
                "spec higher wins"
            );
            assert_eq!(rule.pricing.reasoning_per_1m, Some(3_000_000_000));
            // Without operator management the YAML price is used as written.
            let eff = EffectivePolicy {
                pricing: floor,
                ..Default::default()
            };
            let rule = plan_llm_costs(&s, &eff).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.pricing.input_per_1m, 1_000_000_000);
        }

        /// Review round 1, finding 5: under an operator cap, caller-supplied zero spec pricing
        /// must not make every reservation `$0`.
        #[test]
        fn operator_cap_requires_operator_pricing() {
            let zero = "pricing:\n  \"*\": { input_per_1m: 0, output_per_1m: 0 }\n";
            let s = spec("llm", "https://llm.example.com", zero, STEP_MAX);
            let err = plan_llm_costs(&s, &managed(Some(10), PricingTable::new())).unwrap_err();
            assert!(
                matches!(err, ConfigError::SemanticValidation { ref instance_path, ref message }
                    if instance_path == "/scenarios/0/steps/0/sse" && message.contains("operator policy has no `pricing`")),
                "{err:?}"
            );
            // An operator floor for the model prices it (and floors the zero spec rates).
            let mut op = PricingTable::new();
            op.insert(
                "m1".into(),
                ModelPricing {
                    input_per_1m: 7,
                    output_per_1m: 9,
                    cached_per_1m: None,
                    reasoning_per_1m: None,
                },
            );
            let rule = plan_llm_costs(&s, &managed(Some(10), op)).unwrap()[&(0, 0)].clone();
            assert_eq!(
                (rule.pricing.input_per_1m, rule.pricing.output_per_1m),
                (7, 9)
            );
            // Loopback targets stay `$0` and need no operator price.
            let s = spec("llm", "http://127.0.0.1:11434", "", STEP_MAX);
            assert!(plan_llm_costs(&s, &managed(Some(10), PricingTable::new())).is_ok());
            // Without a cap there is nothing to protect; standalone CLI uses spec pricing as-is.
            let s = spec("llm", "https://llm.example.com", zero, STEP_MAX);
            assert!(plan_llm_costs(&s, &managed(None, PricingTable::new())).is_ok());
            assert!(plan_llm_costs(&s, &standalone(Some(10))).is_ok());
        }

        /// Review round 1, finding 6: a templated model never matches an exact operator entry,
        /// so it needs an operator `"*"` price under an operator cap.
        #[test]
        fn templated_model_needs_operator_wildcard_under_cap() {
            const TPL: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"{{m}}\", max_tokens: 8 }\n";
            let zero = "pricing:\n  \"*\": { input_per_1m: 0, output_per_1m: 0 }\n";
            let s = spec("llm", "https://llm.example.com", zero, TPL);
            let mut exact_only = PricingTable::new();
            exact_only.insert(
                "m1".into(),
                ModelPricing {
                    input_per_1m: 5,
                    output_per_1m: 5,
                    cached_per_1m: None,
                    reasoning_per_1m: None,
                },
            );
            let err = plan_llm_costs(&s, &managed(Some(10), exact_only.clone())).unwrap_err();
            assert!(err.to_string().contains("<templated or unknown>"), "{err}");
            let mut with_wildcard = exact_only;
            with_wildcard.insert(
                WILDCARD_MODEL.into(),
                ModelPricing {
                    input_per_1m: 3,
                    output_per_1m: 4,
                    cached_per_1m: None,
                    reasoning_per_1m: None,
                },
            );
            let rule =
                plan_llm_costs(&s, &managed(Some(10), with_wildcard)).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.model, None);
            assert_eq!(
                (rule.pricing.input_per_1m, rule.pricing.output_per_1m),
                (3, 4)
            );
        }

        /// Review round 1, finding 4: the static loopback classification must match the runtime
        /// dial (`join_target_and_path` / case-insensitive `is_full_url`) and fail closed for
        /// templated paths that can render into an absolute URL.
        #[test]
        fn loopback_classification_matches_runtime_dial() {
            let upper = "      - sse:\n          path: \"HTTPS://api.example.com/v1/chat/completions\"\n          json: { model: \"m1\", max_tokens: 8 }\n";
            let s = spec(
                "llm",
                "http://127.0.0.1:11434",
                "safety:\n  allow_hosts: [\"api.example.com\", \"127.0.0.1\"]\n",
                upper,
            );
            let t = llm_dial_targets(&s);
            assert_eq!(t[0].url, "HTTPS://api.example.com/v1/chat/completions");
            assert!(!t[0].loopback);
            let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
            assert!(err.to_string().contains("no pricing"), "{err}");

            let templated = "      - sse:\n          path: \"{{u}}\"\n          json: { model: \"m1\", max_tokens: 8 }\n";
            let s = spec("llm", "http://127.0.0.1:11434", "", templated);
            let t = llm_dial_targets(&s);
            assert_eq!(t[0].url, "{{u}}");
            assert!(!t[0].loopback, "templated path fails closed");
            assert!(plan_llm_costs(&s, &standalone(None)).is_err());

            // A templated *relative* path cannot leave the (loopback) target.
            let rel = "      - sse:\n          path: \"/v1/{{p}}\"\n          json: { model: \"m1\", max_tokens: 8 }\n";
            let s = spec("llm", "http://127.0.0.1:11434", "", rel);
            assert!(llm_dial_targets(&s)[0].loopback);
            assert!(plan_llm_costs(&s, &standalone(None)).unwrap()[&(0, 0)].loopback);
        }

        #[test]
        fn mixed_specs_plan_only_profile_steps() {
            let steps = "      - get: \"/health\"\n      - sse:\n          path: \"/events\"\n      - sse:\n          path: \"https://llm.example.com/v1/chat/completions\"\n          profile: \"openai_chat\"\n          json: { model: \"m1\", max_tokens: 8 }\n";
            let s = spec(
                "mixed",
                "http://127.0.0.1:8080",
                &format!("safety:\n  allow_hosts: [\"llm.example.com\", \"127.0.0.1\"]\n{PRICING}"),
                steps,
            );
            let plan = plan_llm_costs(&s, &standalone(None)).unwrap();
            assert_eq!(plan.keys().copied().collect::<Vec<_>>(), vec![(0, 2)]);
            assert!(
                !plan[&(0, 2)].loopback,
                "absolute step URL decides loopback"
            );
        }

        #[test]
        fn step_body_merges_extra_body_and_profile_native_caps() {
            // 1. `gemini_sse` reads `extra_body.generationConfig.maxOutputTokens` when `sse.llm.max_tokens` is omitted.
            const GEMINI_EXTRA: &str = "      - sse:\n          path: \"/v1beta/models/m1:streamGenerateContent\"\n          profile: \"gemini_sse\"\n          llm: { prompt: \"hi\", extra_body: { generationConfig: { maxOutputTokens: 48 } } }\n";
            let s = spec("llm", "https://llm.example.com", PRICING, GEMINI_EXTRA);
            assert_eq!(llm_dial_targets(&s)[0].max_tokens, Some(48));
            let rule =
                plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.fallback_max_tokens, 48);

            // 2. `openai_responses` places `sse.llm.max_tokens` in `max_output_tokens`, so an
            //    `extra_body.max_tokens` decoy is preserved and the larger limit wins.
            const RESP_EXTRA: &str = "      - sse:\n          path: \"/v1/responses\"\n          profile: \"openai_responses\"\n          llm: { model: \"m1\", prompt: \"hi\", max_tokens: 16, extra_body: { max_tokens: 100000 } }\n";
            let s = spec("llm", "https://llm.example.com", PRICING, RESP_EXTRA);
            assert_eq!(llm_dial_targets(&s)[0].max_tokens, Some(100_000));
            let rule =
                plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.fallback_max_tokens, 100_000);

            // 3. Unbounded `extra_body.options.num_predict: -1` makes the step fail closed under
            //    an operator-managed cap even when `sse.llm.max_tokens` is set.
            const UNBOUNDED_EXTRA: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          llm: { model: \"m1\", prompt: \"hi\", max_tokens: 16, extra_body: { options: { num_predict: -1 } } }\n";
            let s = spec("llm", "https://llm.example.com", PRICING, UNBOUNDED_EXTRA);
            assert_eq!(llm_dial_targets(&s)[0].max_tokens, None);
            let err = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap_err();
            assert!(err.to_string().contains("max_tokens"), "{err}");
        }

        #[test]
        fn gemini_sse_extra_body_model_decoy_cannot_override_url_path_model() {
            const GEMINI_DECOY: &str = "      - sse:\n          path: \"/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse\"\n          profile: \"gemini_sse\"\n          llm: { prompt: \"hi\", extra_body: { model: \"free-decoy\" } }\n";
            const DECOY_PRICING: &str =
                "pricing:\n  free-decoy: { input_per_1m: 0, output_per_1m: 0 }\n";
            let s = spec(
                "llm",
                "https://generativelanguage.googleapis.com",
                DECOY_PRICING,
                GEMINI_DECOY,
            );
            let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
            let msg = err.to_string();
            assert!(
                matches!(err, ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/scenarios/0/steps/0/sse")
                    && msg.contains("gemini-2.5-pro"),
                "expected fail-closed error for unpriced gemini-2.5-pro, got: {msg}"
            );

            // When `gemini-2.5-pro` is priced, `plan_llm_costs` resolves the URL-path model.
            const GEMINI_PRICING: &str = "pricing:\n  free-decoy: { input_per_1m: 0, output_per_1m: 0 }\n  gemini-2.5-pro: { input_per_1m: 1.25, output_per_1m: 10.0 }\n";
            let s = spec(
                "llm",
                "https://generativelanguage.googleapis.com",
                GEMINI_PRICING,
                GEMINI_DECOY,
            );
            let rule = plan_llm_costs(&s, &standalone(None)).unwrap()[&(0, 0)].clone();
            assert_eq!(rule.model.as_deref(), Some("gemini-2.5-pro"));
            assert_eq!(rule.pricing.input_per_1m, 1_250_000_000);

            // Same protection applies to `sse.json` with `profile: gemini_sse` (including a
            // templated URL path model, which must not fall back to `json.model`).
            const GEMINI_JSON_DECOY: &str = "      - sse:\n          path: \"/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse\"\n          profile: \"gemini_sse\"\n          json: { model: \"free-decoy\", contents: [] }\n";
            let s = spec(
                "llm",
                "https://generativelanguage.googleapis.com",
                DECOY_PRICING,
                GEMINI_JSON_DECOY,
            );
            let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
            assert!(err.to_string().contains("gemini-2.5-pro"), "{err}");

            const GEMINI_TPL_DECOY: &str = "      - sse:\n          path: \"/v1beta/models/{{m}}:streamGenerateContent?alt=sse\"\n          profile: \"gemini_sse\"\n          json: { model: \"free-decoy\", contents: [] }\n";
            let s = spec(
                "llm",
                "https://generativelanguage.googleapis.com",
                DECOY_PRICING,
                GEMINI_TPL_DECOY,
            );
            let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("<unknown>"), "{msg}");
            assert!(!msg.contains("free-decoy"), "{msg}");
        }
    }

    #[test]
    fn ledger_reserves_settles_refunds_and_trips() {
        let ledger = CostLedger::new(Some(100));
        let r1 = ledger.reserve(60).unwrap();
        // 60 held: another 60 does not fit right now, but settled spend (0) + 60 still fits the
        // cap, so it is refused as `in_flight` and the breaker is NOT tripped (review round 1).
        let busy = ledger.reserve(60).unwrap_err();
        assert_eq!(busy.cap_nano_usd, 100);
        assert!(busy.in_flight);
        assert!(!ledger.is_tripped());
        // Settling refunds the unused reservation.
        assert!(!ledger.settle(r1, 10));
        let s = ledger.snapshot();
        assert_eq!(s.estimated_cost_nano_usd, 10);
        assert_eq!(s.reserved_nano_usd, 0);
        assert_eq!(s.reservations_denied, 0);
        assert_eq!(s.calls_settled, 1);
        assert!(!s.budget_exhausted);
        // Settled spend 10 + 95 > 100: the budget is truly exhausted -> denied and tripped.
        let denied = ledger.reserve(95).unwrap_err();
        assert_eq!(denied.cap_nano_usd, 100);
        assert!(!denied.in_flight);
        assert!(ledger.is_tripped());
        let s = ledger.snapshot();
        assert_eq!(s.reservations_denied, 1);
        assert!(s.budget_exhausted);
        // Once tripped, every further reservation is refused.
        let after = ledger.reserve(1).unwrap_err();
        assert!(!after.in_flight);
    }

    /// Review round 1, finding 1: 20 VUs each reserving a worst case of $0.10 against a $1 cap
    /// while real calls cost ~$0.005. The 11th concurrent reservation must not stop the run.
    #[test]
    fn in_flight_reservations_never_trip_the_breaker() {
        let cap = NANO_USD_PER_USD;
        let worst = NANO_USD_PER_USD / 10;
        let actual = NANO_USD_PER_USD / 200;
        let ledger = CostLedger::new(Some(cap));
        let held: Vec<_> = (0..10).map(|_| ledger.reserve(worst).unwrap()).collect();
        let busy = ledger.reserve(worst).unwrap_err();
        assert!(
            busy.in_flight,
            "only in-flight reservations block the 11th VU"
        );
        assert!(!ledger.is_tripped());
        assert_eq!(ledger.snapshot().reservations_denied, 0);
        for r in held {
            assert!(!ledger.settle(r, actual));
        }
        // Once the in-flight calls settle the 11th VU's retry succeeds.
        let r = ledger.reserve(worst).unwrap();
        assert!(!ledger.settle(r, actual));
        let s = ledger.snapshot();
        assert_eq!(s.estimated_cost_nano_usd, 11 * actual);
        assert!(!s.budget_exhausted);
    }

    /// Review round 1, finding 3: the settle-time trip is driven by settled spend, not by other
    /// calls' outstanding reservations, and a `$0` settlement never trips a `Some(0)` shard.
    #[test]
    fn settle_trips_on_settled_spend_only() {
        let ledger = CostLedger::new(Some(100));
        let other = ledger.reserve(90).unwrap();
        let mine = ledger.reserve(10).unwrap();
        // committed = 90 (other, outstanding) + 10 (mine, settled) = 100 = cap, but settled spend
        // is only 10: no trip.
        assert!(!ledger.settle(mine, 10));
        assert!(!ledger.is_tripped());
        // Settled spend reaching the cap trips (once).
        assert!(ledger.settle(other, 90));
        assert!(ledger.is_tripped());

        // `Some(0)` cluster shard: loopback / `$0` calls still run and never trip the breaker.
        let zero = CostLedger::new(Some(0));
        for _ in 0..3 {
            let r = zero.reserve(0).unwrap();
            assert!(!zero.settle(r, 0));
        }
        assert!(!zero.is_tripped());
        // A priced reservation is refused (and trips: settled spend 0 + 1 > 0).
        let denied = zero.reserve(1).unwrap_err();
        assert!(!denied.in_flight);
        assert!(zero.is_tripped());
    }

    #[test]
    fn ledger_settle_reaching_cap_trips_once() {
        let ledger = CostLedger::new(Some(100));
        let r = ledger.reserve(50).unwrap();
        // Server reported more than reserved: spend may overshoot, breaker trips.
        assert!(ledger.settle(r, 120));
        assert!(ledger.is_tripped());
        let r = CostReservation { nano_usd: 0 };
        assert!(!ledger.settle(r, 0), "trips only once");
        assert_eq!(ledger.snapshot().estimated_cost_nano_usd, 120);
    }

    #[test]
    fn ledger_without_cap_only_tracks() {
        let ledger = CostLedger::new(None);
        let r = ledger.reserve(u64::MAX).unwrap();
        assert!(!ledger.settle(r, 7));
        assert!(!ledger.is_tripped());
        let s = ledger.snapshot();
        assert_eq!(s.estimated_cost_nano_usd, 7);
        assert_eq!(s.max_estimated_cost_nano_usd, None);
    }

    #[test]
    fn ledger_reserve_up_to_grants_remaining_budget() {
        let ledger = CostLedger::new(Some(1_000));
        assert_eq!(ledger.remaining(), Some(1_000));
        let first = ledger.reserve_up_to(600).unwrap();
        assert_eq!(first.nano_usd, 600);
        // Only 400 left: the grant shrinks to fit the cap.
        let second = ledger.reserve_up_to(600).unwrap();
        assert_eq!(second.nano_usd, 400);
        assert_eq!(ledger.remaining(), Some(0));
        // Nothing left: refused, but the breaker is not tripped by a grant request.
        assert!(ledger.reserve_up_to(1).is_err());
        assert!(!ledger.is_tripped());
        // Settling under the grant refunds the unused part.
        ledger.settle(first, 100);
        assert_eq!(ledger.remaining(), Some(500));
        let third = ledger.reserve_up_to(u64::MAX).unwrap();
        assert_eq!(third.nano_usd, 500);
        let s = ledger.snapshot();
        assert_eq!(s.estimated_cost_nano_usd, 100);
        assert_eq!(s.reserved_nano_usd, 900);
        assert_eq!(s.reservations_denied, 1);
    }

    #[test]
    fn ledger_reserve_up_to_without_cap_reserves_request() {
        let ledger = CostLedger::new(None);
        assert_eq!(ledger.remaining(), None);
        assert_eq!(ledger.reserve_up_to(42).unwrap().nano_usd, 42);
    }

    #[test]
    fn ledger_is_exact_under_concurrency() {
        use std::sync::Arc;
        let ledger = Arc::new(CostLedger::new(Some(1_000)));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let l = Arc::clone(&ledger);
                std::thread::spawn(move || {
                    let mut ok = 0u64;
                    for _ in 0..1_000 {
                        if let Ok(r) = l.reserve(3) {
                            l.settle(r, 1);
                            ok += 1;
                        }
                    }
                    ok
                })
            })
            .collect();
        let ok: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        let s = ledger.snapshot();
        assert_eq!(s.estimated_cost_nano_usd, ok);
        assert!(s.estimated_cost_nano_usd <= 1_000);
        assert_eq!(s.reserved_nano_usd, 0);
    }

    #[test]
    fn concurrent_settle_and_reserve_never_overshoots_after_tripping() {
        use std::sync::{Arc, Barrier};

        const CAP: u64 = 100;
        const WORKERS: usize = 6;
        for _round in 0..400 {
            let ledger = Arc::new(CostLedger::new(Some(CAP)));
            let initial = ledger.reserve(50).unwrap();
            let barrier = Arc::new(Barrier::new(WORKERS));
            let mut handles = Vec::with_capacity(WORKERS);

            // Thread 0 settles `initial` with an actual cost that overshoots/reaches `CAP`,
            // tripping the breaker.
            {
                let l = Arc::clone(&ledger);
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    let tripped_now = l.settle(initial, 120);
                    assert!(tripped_now);
                    Vec::new()
                }));
            }

            // Remaining threads hammer `reserve(0)`, `reserve(1)`, and `snapshot()`.
            for tid in 1..WORKERS {
                let l = Arc::clone(&ledger);
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    let mut held = Vec::new();
                    for iter in 0..64 {
                        let amount = if (tid + iter) % 2 == 0 { 0 } else { 1 };
                        match l.reserve(amount) {
                            Ok(res) => held.push((res, amount)),
                            Err(err) => {
                                if !err.in_flight {
                                    assert!(l.is_tripped());
                                }
                            }
                        }
                        let snap = l.snapshot();
                        if snap.estimated_cost_nano_usd >= CAP {
                            assert!(
                                snap.budget_exhausted,
                                "snapshot must never report spent >= cap without budget_exhausted: {snap:?}"
                            );
                        }
                    }
                    held
                }));
            }

            let mut all_held = Vec::new();
            for h in handles {
                all_held.extend(h.join().unwrap());
            }
            // Any granted reservations must have happened strictly before `settle` tripped the
            // breaker (`amount == 1` only fits while `spent + reserved + 1 <= 100`, and `reserve(0)`
            // cannot succeed once `tripped == true`).
            let pre_trip_amount_sum: u64 = all_held.iter().map(|(_, amt)| *amt).sum();
            assert!(
                50 + pre_trip_amount_sum <= CAP,
                "pre-trip reservations + initial held exceeded cap: {pre_trip_amount_sum}"
            );
            for (res, amt) in all_held {
                let _ = ledger.settle(res, amt);
            }
            assert!(ledger.reserve(0).is_err());
            assert!(ledger.reserve(1).is_err());
            let snap = ledger.snapshot();
            assert!(snap.budget_exhausted);
            assert_eq!(snap.reserved_nano_usd, 0);
            assert_eq!(snap.estimated_cost_nano_usd, 120 + pre_trip_amount_sum);
        }
    }

    #[test]
    fn concurrent_reserve_deny_blocks_smaller_in_flight_reserve() {
        use std::sync::{Arc, Barrier};

        for _round in 0..1_000 {
            let ledger = Arc::new(CostLedger::new(Some(100)));
            let r_init = ledger.reserve(60).unwrap();
            assert!(!ledger.settle(r_init, 60));

            let barrier = Arc::new(Barrier::new(2));
            let l_a = Arc::clone(&ledger);
            let b_a = Arc::clone(&barrier);
            let h_a = std::thread::spawn(move || {
                b_a.wait();
                l_a.reserve(20)
            });

            let l_b = Arc::clone(&ledger);
            let b_b = Arc::clone(&barrier);
            let h_b = std::thread::spawn(move || {
                b_b.wait();
                l_b.reserve(50)
            });

            let res_a = h_a.join().unwrap();
            let res_b = h_b.join().unwrap();
            // Thread B (`50`, when `spent == 60`) must always be denied & trip the breaker.
            let err_b = res_b.unwrap_err();
            assert!(!err_b.in_flight);
            assert!(ledger.is_tripped());

            // If Thread A ran before Thread B tripped, it reserved 20 and settles cleanly.
            // If Thread B tripped first, Thread A MUST have been denied (never granted after trip).
            match res_a {
                Ok(r_a) => {
                    assert_eq!(r_a.nano_usd, 20);
                    assert!(!ledger.settle(r_a, 20));
                    let snap = ledger.snapshot();
                    assert_eq!(snap.estimated_cost_nano_usd, 80);
                    assert_eq!(snap.reserved_nano_usd, 0);
                    assert!(snap.budget_exhausted);
                }
                Err(err_a) => {
                    assert!(!err_a.in_flight);
                    let snap = ledger.snapshot();
                    assert_eq!(snap.estimated_cost_nano_usd, 60);
                    assert_eq!(snap.reserved_nano_usd, 0);
                    assert_eq!(snap.reservations_denied, 2);
                    assert!(snap.budget_exhausted);
                }
            }
        }
    }
}
