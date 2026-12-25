use super::super::*;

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
