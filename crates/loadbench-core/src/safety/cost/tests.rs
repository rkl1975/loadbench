//! Unit tests for LLM pricing, request extraction, cost planning, and the nano-USD ledger.

mod currency_pricing;
mod ledger;
#[cfg(feature = "llm")]
mod plan;
mod request_extract;
