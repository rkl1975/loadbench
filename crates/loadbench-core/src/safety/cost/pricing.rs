//! Per-model token pricing, pricing tables, and floor-merge helpers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::currency::{TOKENS_PER_PRICING_UNIT, serde_rate_usd, serde_rate_usd_opt};

/// Pricing-table key matching any model without an exact entry.
pub const WILDCARD_MODEL: &str = "*";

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
