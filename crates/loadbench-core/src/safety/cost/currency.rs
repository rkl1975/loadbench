//! Exact-integer nano-USD conversion helpers and `serde` USD adapters.

use thiserror::Error;

/// nano-USD per USD.
pub const NANO_USD_PER_USD: u64 = 1_000_000_000;
/// Rates are quoted per this many tokens.
pub const TOKENS_PER_PRICING_UNIT: u64 = 1_000_000;
/// Output-token reservation used in standalone CLI mode when an LLM request omits `max_tokens`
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
