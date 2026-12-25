//! Cost-ledger reservation backoff and settlement helpers for LLM requests.

use crate::protocols::llm::{LlmCallOutcome, estimate_tokens_from_chars};
use crate::safety::cost::ChargedTokens;
use crate::safety::{BudgetExhausted, CostLedger, CostReservation, LlmCostRule};

use super::sinks::LlmOutcomeSink;

/// Reconciled cost of one finished (or abandoned) call in nano-USD (ledger phases 2 and 3).
///
/// * `$0` for HTTP `429` and for failures before response headers, or without a cost rule.
/// * Aborted / timed-out / cancelled streams: prompt (server value else `prompt_est`) plus
///   `max(char/4 of emitted text, reported completion)` output tokens at `max(output, reasoning)`.
/// * Completed 2xx streams without server `completion_tokens`: `max(char/4, max_tokens)` output
///   tokens at `max(output, reasoning)` (the full output reservation), since hidden reasoning
///   tokens are billed by the provider but never streamed.
/// * Other completed streams: server `usage`, with `prompt_est` / `char/4` fallbacks per field.
#[must_use]
pub fn settle_cost_nano(
    rule: Option<&LlmCostRule>,
    o: &LlmCallOutcome,
    prompt_est: u64,
    max_tokens: u64,
) -> u64 {
    let Some(rule) = rule else {
        return 0;
    };
    if o.rate_limited || !o.headers_received {
        return 0;
    }
    let usage = o.usage.unwrap_or_default();
    let prompt = usage.prompt_tokens.unwrap_or(prompt_est);
    let cached = usage.cached_tokens.unwrap_or(0);
    if o.aborted || o.timed_out || o.cancelled {
        let out =
            estimate_tokens_from_chars(o.emitted_chars).max(usage.completion_tokens.unwrap_or(0));
        return rule.pricing.aborted_cost_nano(prompt, cached, out);
    }
    if usage.completion_tokens.is_none() && o.status.is_some_and(|s| (200..300).contains(&s)) {
        let out = o.estimated_output_tokens.max(max_tokens);
        return rule.pricing.aborted_cost_nano(prompt, cached, out);
    }
    rule.pricing.cost_nano(ChargedTokens {
        prompt,
        cached,
        completion: usage.completion_tokens.unwrap_or(o.estimated_output_tokens),
        reasoning: usage.reasoning_tokens.unwrap_or(0),
    })
}

/// Reservation held by an in-flight call until it is settled.
pub(super) struct HeldBudget<'a> {
    pub(super) ledger: &'a CostLedger,
    pub(super) reservation: CostReservation,
    pub(super) rule: Option<&'a LlmCostRule>,
    pub(super) prompt_est: u64,
    /// Output-token limit the reservation was sized with.
    pub(super) max_tokens: u64,
}

pub(super) enum ReserveError {
    Budget(BudgetExhausted),
    Stopped,
}

async fn wait_for_stop_watch(rx: &mut tokio::sync::watch::Receiver<u8>) {
    while *rx.borrow() == 0 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Reserve `amount`, backing off while only other calls' in-flight reservations block it
/// ([`BudgetExhausted::in_flight`]). Returns the first non-retryable refusal (breaker tripped)
/// or [`ReserveError::Stopped`] if graceful stop is requested while waiting.
pub(super) async fn reserve_waiting_for_in_flight(
    ledger: &CostLedger,
    amount: u64,
    sink: &dyn LlmOutcomeSink,
) -> Result<CostReservation, ReserveError> {
    let mut backoff = std::time::Duration::from_millis(2);
    let mut stop_rx = sink.stop_watch();
    loop {
        if sink.stop_requested() {
            if ledger.is_tripped() {
                return ledger.reserve(amount).map_err(ReserveError::Budget);
            }
            return Err(ReserveError::Stopped);
        }
        match ledger.reserve(amount) {
            Ok(r) => return Ok(r),
            Err(e) if e.in_flight => {
                if sink.stop_requested() {
                    if ledger.is_tripped() {
                        return ledger.reserve(amount).map_err(ReserveError::Budget);
                    }
                    return Err(ReserveError::Stopped);
                }
                match stop_rx.as_mut() {
                    Some(rx) => {
                        tokio::select! {
                            biased;
                            _ = wait_for_stop_watch(rx) => {
                                if ledger.is_tripped() {
                                    return ledger.reserve(amount).map_err(ReserveError::Budget);
                                }
                                return Err(ReserveError::Stopped);
                            }
                            () = tokio::time::sleep(backoff) => {}
                        }
                    }
                    None => tokio::time::sleep(backoff).await,
                }
                backoff = (backoff * 2).min(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(ReserveError::Budget(e)),
        }
    }
}
