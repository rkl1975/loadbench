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
#[path = "cost_tests.rs"]
mod tests;
