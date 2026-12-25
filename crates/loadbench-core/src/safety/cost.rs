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

mod currency;
mod ledger;
mod planner;
mod pricing;

pub use currency::{
    CostParseError, MAX_USD_AMOUNT, NANO_USD_PER_USD, TOKENS_PER_PRICING_UNIT, nano_to_usd,
    parse_max_cost_usd, rate_usd_to_nano, serde_budget_usd, serde_rate_usd, serde_rate_usd_opt,
    usd_to_nano,
};
pub use ledger::{BudgetExhausted, CostLedger, CostReservation, LlmCostSummary};
pub use planner::{
    DEFAULT_RESERVATION_MAX_TOKENS, LlmCostRule, LlmDialTarget, is_loopback_url, llm_dial_targets,
    plan_llm_costs, request_max_tokens, request_model, request_model_for_profile,
};
pub use pricing::{
    ChargedTokens, ModelPricing, PricingTable, WILDCARD_MODEL, builtin_pricing_table,
    lookup_pricing, merge_pricing_floors,
};

#[cfg(test)]
#[path = "cost_tests.rs"]
mod tests;
