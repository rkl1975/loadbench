use std::sync::Arc;

use loadbench_core::config::Spec;
use loadbench_core::safety::{CostLedger, CostReservation, EffectivePolicy, plan_llm_costs};

use super::config::McpSandbox;
use crate::sandbox::SandboxError;

/// One MCP tool invocation's slice of the session LLM budget (#181).
///
/// The run gets its own [`CostLedger`] capped at the granted amount (attach it with
/// `RunnerOptions::with_cost_ledger`). When the hold is dropped — after the run finishes, or
/// immediately if the runner never starts — the session ledger is settled with the run's settled
/// spend plus any still-outstanding reservations (conservative, never clamped to the grant, so an
/// overspending run is charged in full), refunding the rest.
#[derive(Debug)]
pub struct McpRunBudget {
    session: Arc<CostLedger>,
    reservation: Option<CostReservation>,
    run_ledger: Arc<CostLedger>,
}

impl McpRunBudget {
    /// Per-run ledger capped at [`Self::granted_nano_usd`].
    #[must_use]
    pub fn ledger(&self) -> &Arc<CostLedger> {
        &self.run_ledger
    }

    /// nano-USD granted to this run from the session budget.
    #[must_use]
    pub fn granted_nano_usd(&self) -> u64 {
        self.reservation.map_or(0, |r| r.nano_usd)
    }
}

impl Drop for McpRunBudget {
    fn drop(&mut self) {
        if let Some(reservation) = self.reservation.take() {
            let run = self.run_ledger.snapshot();
            // Never clamp to the grant: a run can settle above its reservation (server `usage`
            // above the `char/4` prompt estimate), and that money is spent. Charging the real
            // amount keeps the session ledger honest so later invocations get less (and the
            // session breaker trips) instead of re-granting budget that was already spent.
            let used = run
                .estimated_cost_nano_usd
                .saturating_add(run.reserved_nano_usd);
            self.session.settle(reservation, used);
        }
    }
}

impl McpSandbox {
    /// Session-wide LLM cost ledger (`None` when no operator cost cap is configured).
    #[must_use]
    // allow-public-api: used by llm_budget_integration and loadbench-cli mcp_tests
    pub fn session_cost_ledger(&self) -> Option<&Arc<CostLedger>> {
        self.session_cost.as_ref()
    }

    /// Reserve this invocation's share of the session LLM budget (#181).
    ///
    /// Returns `Ok(None)` when no operator cost cap is configured or `spec` has no LLM steps.
    /// Otherwise grants `min(effective cap, session remaining)` nano-USD, narrows
    /// `effective.max_estimated_cost_usd` to the grant, and returns the hold whose per-run ledger
    /// the runner must use. Fails with [`SandboxError::LlmBudgetExhausted`] when the session
    /// budget is fully spent or held by concurrently running tests.
    pub fn reserve_llm_run_budget(
        &self,
        spec: &Spec,
        effective: &mut EffectivePolicy,
    ) -> Result<Option<McpRunBudget>, SandboxError> {
        let Some(session) = &self.session_cost else {
            return Ok(None);
        };
        // A spec without LLM steps spends nothing; a pricing / max_tokens error is reported by
        // runner construction with its precise instance path.
        match plan_llm_costs(spec, effective) {
            Ok(plan) if !plan.is_empty() => {}
            _ => return Ok(None),
        }
        let want = effective.max_estimated_cost_usd.unwrap_or(u64::MAX);
        let reservation = session.reserve_up_to(want).map_err(|e| {
            let s = session.snapshot();
            SandboxError::LlmBudgetExhausted {
                cap_nano_usd: e.cap_nano_usd,
                spent_nano_usd: s
                    .estimated_cost_nano_usd
                    .saturating_add(s.reserved_nano_usd),
            }
        })?;
        effective.max_estimated_cost_usd = Some(reservation.nano_usd);
        Ok(Some(McpRunBudget {
            session: Arc::clone(session),
            run_ledger: Arc::new(CostLedger::new(Some(reservation.nano_usd))),
            reservation: Some(reservation),
        }))
    }

    #[cfg(test)]
    pub(crate) fn reserve_test_budget(&self, want: u64) -> Result<McpRunBudget, SandboxError> {
        let session = self
            .session_cost
            .as_ref()
            .expect("session_cost must be configured");
        let reservation = session.reserve_up_to(want).map_err(|e| {
            let s = session.snapshot();
            SandboxError::LlmBudgetExhausted {
                cap_nano_usd: e.cap_nano_usd,
                spent_nano_usd: s
                    .estimated_cost_nano_usd
                    .saturating_add(s.reserved_nano_usd),
            }
        })?;
        Ok(McpRunBudget {
            session: Arc::clone(session),
            run_ledger: Arc::new(CostLedger::new(Some(reservation.nano_usd))),
            reservation: Some(reservation),
        })
    }
}
