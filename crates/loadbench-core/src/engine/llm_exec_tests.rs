use std::sync::atomic::{AtomicU64, Ordering};

use super::budget::{HeldBudget, ReserveError, reserve_waiting_for_in_flight};
use super::executor::CancelGuard;
use super::*;
use crate::config::LlmProfile;
use crate::protocols::llm::{LlmCallOutcome, LlmObserver, LlmStreamSpec};
use crate::protocols::llm_request::LlmRequestEstimate;
use crate::safety::{CostLedger, LlmCostRule};

#[test]
fn cancel_guard_records_once_only_when_armed() {
    let stats = LlmRunStats::default();
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    drop(CancelGuard {
        observer: LlmObserver::new(&spec),
        profile: spec.profile,
        request: LlmRequestEstimate::default(),
        sink: &stats,
        budget: None,
        armed: true,
    });
    let t = stats.snapshot();
    assert_eq!((t.calls, t.cancelled, t.aborted), (1, 1, 0));
    drop(CancelGuard {
        observer: LlmObserver::new(&spec),
        profile: spec.profile,
        request: LlmRequestEstimate::default(),
        sink: &stats,
        budget: None,
        armed: false,
    });
    assert_eq!(stats.snapshot().calls, 1);
}

fn rule() -> LlmCostRule {
    LlmCostRule {
        model: Some("m".into()),
        // 1000 nano/token input, 100 cached, 2000 output, 5000 reasoning.
        pricing: crate::safety::ModelPricing {
            input_per_1m: 1_000_000_000,
            output_per_1m: 2_000_000_000,
            cached_per_1m: Some(100_000_000),
            reasoning_per_1m: Some(5_000_000_000),
        },
        loopback: false,
        fallback_max_tokens: 16,
    }
}

fn with_headers(status: u16) -> LlmCallOutcome {
    let mut o = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    o.status = Some(status);
    o.headers_received = true;
    o.rate_limited = status == 429;
    o
}

#[test]
fn settle_reconciles_server_usage() {
    let mut o = with_headers(200);
    o.usage = Some(crate::protocols::llm::LlmUsage {
        prompt_tokens: Some(10),
        completion_tokens: Some(6),
        cached_tokens: Some(4),
        reasoning_tokens: Some(2),
    });
    // 6*1000 + 4*100 + 4*2000 + 2*5000
    assert_eq!(
        settle_cost_nano(Some(&rule()), &o, 999, 16),
        6000 + 400 + 8000 + 10_000
    );
    // Server completion_tokens but no prompt_tokens: prompt estimate + reported completion.
    let mut o = with_headers(200);
    o.emitted_chars = 9;
    o.estimated_output_tokens = 3;
    o.usage = Some(crate::protocols::llm::LlmUsage {
        completion_tokens: Some(3),
        ..Default::default()
    });
    assert_eq!(
        settle_cost_nano(Some(&rule()), &o, 5, 16),
        5 * 1000 + 3 * 2000
    );
    // Without a rule nothing is charged.
    assert_eq!(settle_cost_nano(None, &o, 5, 16), 0);
}

/// Review round 1, finding 7: a completed stream that reports no `completion_tokens` (usage
/// disabled via `stream_options.include_usage: false`, raw bodies without usage) cannot
/// refund hidden reasoning tokens: it keeps the full output reservation.
#[test]
fn settle_without_server_completion_keeps_output_reservation() {
    let mut o = with_headers(200);
    o.emitted_chars = 9;
    o.estimated_output_tokens = 3;
    // max(3, 16) output tokens at max(output 2000, reasoning 5000).
    assert_eq!(
        settle_cost_nano(Some(&rule()), &o, 5, 16),
        5 * 1000 + 16 * 5000
    );
    // Settled cost equals the reservation, so nothing is refunded.
    assert_eq!(
        settle_cost_nano(Some(&rule()), &o, 5, 16),
        rule().pricing.reservation_nano(5, 16)
    );
    // Visible output above max_tokens is still charged in full.
    o.estimated_output_tokens = 40;
    assert_eq!(
        settle_cost_nano(Some(&rule()), &o, 5, 16),
        5 * 1000 + 40 * 5000
    );
    // Prompt-only usage blocks do not count as a completion report either.
    o.estimated_output_tokens = 3;
    o.usage = Some(crate::protocols::llm::LlmUsage {
        prompt_tokens: Some(6),
        ..Default::default()
    });
    assert_eq!(
        settle_cost_nano(Some(&rule()), &o, 5, 16),
        6 * 1000 + 16 * 5000
    );
}

/// Review round 1, finding 1: a call blocked only by in-flight reservations waits for them
/// to settle instead of tripping the breaker.
#[tokio::test]
async fn reservation_waits_for_in_flight_calls_instead_of_tripping() {
    let ledger = std::sync::Arc::new(CostLedger::new(Some(100)));
    let held = ledger.reserve(80).unwrap();
    let l2 = std::sync::Arc::clone(&ledger);
    let waiter =
        tokio::spawn(async move { reserve_waiting_for_in_flight(&l2, 50, &NoopLlmSink).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(!waiter.is_finished(), "blocked by the in-flight 80");
    assert!(!ledger.is_tripped());
    ledger.settle(held, 10);
    let got = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
        .await
        .unwrap()
        .unwrap()
        .ok()
        .expect("reservation succeeds after settlement");
    assert_eq!(got.nano_usd, 50);
    assert!(!ledger.is_tripped());
    // Settled 10 + 95 > 100: a true exhaustion returns immediately and trips.
    let denied = match reserve_waiting_for_in_flight(&ledger, 95, &NoopLlmSink).await {
        Err(ReserveError::Budget(e)) => e,
        other => panic!("expected ReserveError::Budget, got {}", other.is_ok()),
    };
    assert!(!denied.in_flight);
    assert!(ledger.is_tripped());
}

#[tokio::test]
async fn reservation_wait_aborts_when_graceful_stop_requested() {
    struct StopSink(tokio::sync::watch::Sender<u8>);
    impl LlmOutcomeSink for StopSink {
        fn record(&self, _o: &LlmCallOutcome) {}
        fn stop_requested(&self) -> bool {
            *self.0.borrow() >= 1
        }
        fn stop_watch(&self) -> Option<tokio::sync::watch::Receiver<u8>> {
            Some(self.0.subscribe())
        }
    }

    let ledger = std::sync::Arc::new(CostLedger::new(Some(100)));
    let held = ledger.reserve(80).unwrap();
    let (tx, _rx) = tokio::sync::watch::channel(0u8);
    let sink = std::sync::Arc::new(StopSink(tx.clone()));
    let l2 = std::sync::Arc::clone(&ledger);
    let s2 = std::sync::Arc::clone(&sink);
    let waiter =
        tokio::spawn(async move { reserve_waiting_for_in_flight(&l2, 50, s2.as_ref()).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(!waiter.is_finished());

    let _ = tx.send(1);
    let res = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(res, Err(ReserveError::Stopped)));
    assert!(!ledger.is_tripped());
    ledger.settle(held, 10);
}

#[test]
fn settle_is_free_only_for_429_and_pre_header_failures() {
    let mut o = with_headers(429);
    o.emitted_chars = 100;
    assert_eq!(settle_cost_nano(Some(&rule()), &o, 50, 16), 0);
    let mut pre = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    pre.timed_out = true;
    assert_eq!(settle_cost_nano(Some(&rule()), &pre, 50, 16), 0);
    // A 500 after headers still pays for the prompt.
    assert_eq!(
        settle_cost_nano(Some(&rule()), &with_headers(500), 50, 16),
        50 * 1000
    );
}

#[test]
fn settle_aborted_streams_from_emitted_chars() {
    for flag in 0..3 {
        let mut o = with_headers(200);
        match flag {
            0 => o.aborted = true,
            1 => o.timed_out = true,
            _ => o.cancelled = true,
        }
        o.emitted_chars = 10; // ceil(10/4) = 3 tokens at max(output, reasoning) = 5000
        assert_eq!(
            settle_cost_nano(Some(&rule()), &o, 7, 16),
            7 * 1000 + 3 * 5000
        );
        // A larger reported partial completion wins over the estimate.
        o.usage = Some(crate::protocols::llm::LlmUsage {
            completion_tokens: Some(5),
            ..Default::default()
        });
        assert_eq!(
            settle_cost_nano(Some(&rule()), &o, 7, 16),
            7 * 1000 + 5 * 5000
        );
    }
}

#[test]
fn cancelled_call_settles_its_reservation_on_drop() {
    struct Sink {
        stats: LlmRunStats,
        ledger: CostLedger,
        exhausted: AtomicU64,
    }
    impl LlmOutcomeSink for Sink {
        fn record(&self, o: &LlmCallOutcome) {
            self.stats.record(o);
        }
        fn cost_ledger(&self) -> Option<&CostLedger> {
            Some(&self.ledger)
        }
        fn budget_exhausted(&self) {
            self.exhausted.fetch_add(1, Ordering::Relaxed);
        }
    }
    let sink = Sink {
        stats: LlmRunStats::default(),
        ledger: CostLedger::new(Some(1_000_000)),
        exhausted: AtomicU64::new(0),
    };
    let r = rule();
    let mut spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    spec.set_cost_rule(r.clone());
    let reservation = sink.ledger.reserve(500_000).unwrap();
    drop(CancelGuard {
        observer: LlmObserver::new(&spec),
        profile: spec.profile,
        request: LlmRequestEstimate::default(),
        sink: &sink,
        budget: Some(HeldBudget {
            ledger: &sink.ledger,
            reservation,
            rule: spec.cost_rule(),
            prompt_est: 3,
            max_tokens: 16,
        }),
        armed: true,
    });
    // No headers arrived before cancellation: the reservation is fully refunded.
    let snap = sink.ledger.snapshot();
    assert_eq!(snap.reserved_nano_usd, 0);
    assert_eq!(snap.estimated_cost_nano_usd, 0);
    assert_eq!(snap.calls_settled, 1);
    let t = sink.stats.snapshot();
    assert_eq!((t.calls, t.cancelled, t.cost_nano_usd), (1, 1, 0));
    assert_eq!(sink.exhausted.load(Ordering::Relaxed), 0);

    let refused = LlmCallOutcome {
        budget_refused: true,
        ..LlmCallOutcome::empty(LlmProfile::OpenaiChat)
    };
    sink.stats.record(&refused);
    let t = sink.stats.snapshot();
    assert_eq!(
        (t.calls, t.budget_refused),
        (1, 1),
        "refusals are not calls"
    );
}

#[test]
fn budgeted_sink_forwards_and_exposes_the_ledger() {
    let stats = LlmRunStats::default();
    let ledger = CostLedger::new(Some(5));
    let hits = AtomicU64::new(0);
    let cb = || {
        hits.fetch_add(1, Ordering::Relaxed);
    };
    let sink = BudgetedSink {
        inner: &stats,
        ledger: &ledger,
        on_exhausted: &cb,
    };
    assert_eq!(sink.cost_ledger().and_then(CostLedger::cap), Some(5));
    sink.budget_exhausted();
    sink.record(&LlmCallOutcome::empty(LlmProfile::OpenaiChat));
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    assert_eq!(stats.snapshot().calls, 1);
    assert!(NoopLlmSink.cost_ledger().is_none());
}

#[test]
fn stats_fold_usage_and_estimates() {
    let stats = LlmRunStats::default();
    let mut o = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    o.emitted_chars = 9;
    o.estimated_output_tokens = 3;
    o.rate_limited = true;
    LlmOutcomeSink::record(&stats, &o);
    let mut o2 = LlmCallOutcome::empty(LlmProfile::AnthropicMessages);
    o2.usage = Some(crate::protocols::llm::LlmUsage {
        prompt_tokens: Some(10),
        completion_tokens: Some(4),
        cached_tokens: Some(2),
        reasoning_tokens: Some(1),
    });
    stats.record(&o2);
    let t = stats.snapshot();
    assert_eq!(t.calls, 2);
    assert_eq!(t.rate_limited, 1);
    assert_eq!(t.output_tokens, 3 + 4);
    assert_eq!(
        (
            t.prompt_tokens,
            t.completion_tokens,
            t.cached_tokens,
            t.reasoning_tokens
        ),
        (10, 4, 2, 1)
    );
    assert_eq!(t.emitted_chars, 9);
    NoopLlmSink.record(&o2);
}

#[test]
fn phased_sink_skips_distributions_but_keeps_counters_and_summary() {
    use std::time::{Duration, Instant};

    use crate::protocols::llm::{TokenArrival, TokenEventKind};

    let stats = LlmRunStats::default();
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    let mut o = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    o.status = Some(200);
    o.headers_received = true;
    o.request_start = Some(t0);
    o.response_end = Some(t0 + ms(1000));
    o.arrivals = [100, 120, 140]
        .iter()
        .map(|m| TokenArrival {
            at: t0 + ms(*m),
            kind: TokenEventKind::Content,
        })
        .collect();
    o.usage = Some(crate::protocols::llm::LlmUsage {
        prompt_tokens: Some(50),
        completion_tokens: Some(10),
        cached_tokens: Some(20),
        reasoning_tokens: None,
    });
    o.finish_reason = Some("stop".into());

    // Warmup: counters only.
    PhasedLlmSink {
        stats: &stats,
        record_distributions: false,
    }
    .record(&o);
    let s = stats.summary();
    assert_eq!(s.calls, 1);
    assert_eq!(s.ttft.samples, 0);
    assert_eq!(s.finish_reasons.get("stop"), Some(&1));

    // Measured phase: distributions too.
    PhasedLlmSink {
        stats: &stats,
        record_distributions: true,
    }
    .record(&o);
    // A 429 never contributes latency samples.
    let mut limited = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    limited.status = Some(429);
    limited.rate_limited = true;
    limited.request_start = Some(t0);
    stats.record(&limited);

    let s = stats.summary();
    assert_eq!((s.calls, s.rate_limited), (3, 1));
    assert_eq!(s.ttft.samples, 1);
    assert!((s.ttft.p50_ms - 100.0).abs() < 0.5);
    assert_eq!(s.itl.samples, 2);
    // (1000 - 100) / (10 - 1) = 100 ms
    assert!((s.tpot.p50_ms - 100.0).abs() < 0.5);
    assert!((s.e2e.p50_ms - 1000.0).abs() < 1.0);
    assert_eq!(
        (s.input_tokens, s.output_tokens, s.cached_tokens),
        (100, 20, 40)
    );
    assert!((s.window_secs - 1.0).abs() < 1e-9);
    assert!((s.output_tokens_per_sec - 20.0).abs() < 1e-9);
    assert!((s.input_tokens_per_sec - 100.0).abs() < 1e-9);
    assert!((s.cached_tokens_per_sec - 40.0).abs() < 1e-9);
    assert_eq!(s.finish_reasons.get("stop"), Some(&2));
}

#[test]
fn rate_limited_and_pre_header_calls_add_no_input_tokens() {
    let stats = LlmRunStats::default();
    // A 429 whose request body would estimate to 25 input tokens: charged $0 (D6).
    let mut limited = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    limited.status = Some(429);
    limited.headers_received = true;
    limited.rate_limited = true;
    limited.estimated_input_tokens = 25;
    assert!(limited.is_unbilled());
    assert_eq!(limited.billable_input_tokens(), 0);
    stats.record(&limited);
    // Pre-header failure (connect refused, request timeout before headers): $0 too.
    let mut pre_header = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    pre_header.estimated_input_tokens = 25;
    assert!(pre_header.is_unbilled());
    stats.record(&pre_header);
    // A 2xx without server usage falls back to the request-body estimate.
    let mut ok = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    ok.status = Some(200);
    ok.headers_received = true;
    ok.estimated_input_tokens = 25;
    assert!(!ok.is_unbilled());
    assert_eq!(ok.billable_input_tokens(), 25);
    stats.record(&ok);
    let s = stats.summary();
    assert_eq!((s.calls, s.rate_limited, s.input_tokens), (3, 1, 25));
    assert_eq!(s.output_tokens, 0);
}

#[test]
fn input_tokens_use_server_usage_else_request_estimate_for_answered_calls() {
    let stats = LlmRunStats::default();
    let request = LlmRequestEstimate::from_body(
        LlmProfile::OpenaiChat,
        "/v1/chat/completions",
        Some(br#"{"messages":[{"role":"user","content":"abcdefghij"}]}"#),
    );
    assert_eq!(request.estimated_prompt_tokens, 3, "ceil(10 / 4)");

    // Answered, no usage: estimate.
    let mut est = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    est.headers_received = true;
    est.status = Some(200);
    est.request = request.clone();
    assert_eq!(
        est.prompt_tokens(),
        (3, crate::protocols::llm::TokenSource::Estimated)
    );
    stats.record(&est);

    // Answered with usage: server value wins.
    let mut server = est.clone();
    server.usage = Some(crate::protocols::llm::LlmUsage {
        prompt_tokens: Some(40),
        ..Default::default()
    });
    assert_eq!(
        server.prompt_tokens(),
        (40, crate::protocols::llm::TokenSource::Server)
    );
    stats.record(&server);

    // 429 and never-answered calls consume no input.
    let mut limited = est.clone();
    limited.status = Some(429);
    limited.rate_limited = true;
    stats.record(&limited);
    let mut unanswered = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
    unanswered.request = request;
    stats.record(&unanswered);

    let t = stats.snapshot();
    assert_eq!(t.calls, 4);
    assert_eq!(t.input_tokens, 3 + 40);
    assert_eq!(t.prompt_tokens, 40);
}
