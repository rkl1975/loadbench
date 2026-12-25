//! Exact-integer 3-phase nano-USD cost ledger and report summary.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::currency::nano_to_usd;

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
