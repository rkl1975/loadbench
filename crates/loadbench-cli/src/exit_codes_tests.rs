#[cfg(unix)]
use super::sigint::{sigint_registration_warning, spawn_sigint_listener};
use super::*;
use loadbench_core::engine::ShutdownSignal;
use loadbench_core::transport::ShutdownController;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn frozen_v1_exit_codes_are_0_1_2_3_4_130() {
    assert_eq!(ALL, [0, 1, 2, 3, 4, 130]);
    assert_eq!(
        (SUCCESS, FAILED, ABORTED, CONFIG, INTERNAL, SIGINT),
        (0, 1, 2, 3, 4, 130)
    );
    assert_eq!(exit(SIGINT), ExitCode::from(130));
    assert_eq!(exit(SUCCESS), ExitCode::SUCCESS);
}

#[test]
fn load_run_exit_code_precedence() {
    // pass
    assert_eq!(load_run_exit_code(false, false, None, false), 0);
    // thresholds / feeder exhausted / baseline regression
    assert_eq!(load_run_exit_code(false, false, None, true), 1);
    // circuit breaker / cost cap
    assert_eq!(load_run_exit_code(false, true, None, false), 2);
    assert_eq!(load_run_exit_code(false, true, None, true), 2);
    assert_eq!(load_run_exit_code(false, true, Some(4), true), 2);
    // late errors after completed runs
    assert_eq!(load_run_exit_code(false, false, Some(3), true), 3);
    assert_eq!(load_run_exit_code(false, false, Some(4), false), 4);
    // SIGINT
    assert_eq!(load_run_exit_code(true, false, None, false), 130);
    assert_eq!(load_run_exit_code(true, false, None, true), 130);
    assert_eq!(load_run_exit_code(true, false, Some(4), true), 130);
    // SIGINT + breaker: SIGINT wins.
    assert_eq!(load_run_exit_code(true, true, None, true), 130);
}

#[test]
fn sigint_supersedes_abort_note_only_when_both_happened() {
    assert_eq!(
        sigint_supersedes_abort_note(true, true),
        Some("note: circuit breaker also tripped; exit 2 superseded by SIGINT (130)")
    );
    assert_eq!(sigint_supersedes_abort_note(true, false), None);
    assert_eq!(sigint_supersedes_abort_note(false, true), None);
    assert_eq!(sigint_supersedes_abort_note(false, false), None);
}

fn fresh_signal() -> Arc<ShutdownSignal> {
    ShutdownSignal::new(ShutdownController::new(), ShutdownController::new())
}

#[tokio::test]
async fn forwarder_relays_first_and_second_sigint_but_not_internal_stops() {
    let latch = SigintLatch::spawn();
    let target = fresh_signal();
    let _fwd = latch.forward_to(Arc::clone(&target));
    // An internal (non-SIGINT) stop of the latch is never forwarded.
    latch.signal().trigger_graceful_stop();
    tokio::task::yield_now().await;
    assert_eq!(target.stage(), 0);
    assert!(!target.sigint_triggered());

    let latch = SigintLatch::spawn();
    let mut rx = target.subscribe();
    let _fwd = latch.forward_to(Arc::clone(&target));
    latch.signal().handle_sigint();
    tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| *s == 1))
        .await
        .expect("first SIGINT forwarded")
        .expect("watch open");
    assert!(target.sigint_triggered());
    latch.signal().handle_sigint();
    tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| *s == 2))
        .await
        .expect("second SIGINT forwarded as a hard stop")
        .expect("watch open");
}

#[tokio::test]
async fn forwarder_replays_an_already_received_sigint_synchronously() {
    let latch = SigintLatch::spawn();
    latch.signal().handle_sigint();
    let target = fresh_signal();
    let _fwd = latch.forward_to(Arc::clone(&target));
    // No await needed: the pending SIGINT reached the target before forward_to returned.
    assert!(target.sigint_triggered());
    assert_eq!(target.stage(), 1);
}

#[tokio::test]
async fn dropping_the_forwarder_stops_forwarding() {
    let latch = SigintLatch::spawn();
    let target = fresh_signal();
    drop(latch.forward_to(Arc::clone(&target)));
    latch.signal().handle_sigint();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!target.sigint_triggered());
}

#[cfg(unix)]
#[tokio::test]
async fn failed_sigint_registration_is_reported_and_does_not_fake_a_listener() {
    let signal = fresh_signal();
    let task = spawn_sigint_listener(Err(std::io::Error::other("injected")), Arc::clone(&signal));
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("no listener task keeps running after a failed registration")
        .expect("task completes");
    assert!(!signal.sigint_triggered());
    let warning = sigint_registration_warning(&std::io::Error::other("injected"));
    assert!(warning.starts_with("warning: failed to register a SIGINT handler (injected)"));
    assert!(warning.contains("default signal action"), "{warning}");
}

#[tokio::test]
async fn sigint_latch_reports_only_genuine_sigint() {
    let latch = SigintLatch::spawn();
    assert!(!latch.triggered());
    // Internal graceful / hard stops are not SIGINT.
    latch.signal().trigger_graceful_stop();
    latch.signal().trigger_hard_stop();
    assert!(!latch.triggered());
    latch.signal().handle_sigint();
    assert!(latch.triggered());
    tokio::time::timeout(std::time::Duration::from_secs(5), latch.wait())
        .await
        .expect("wait resolves immediately after SIGINT");
}

#[tokio::test]
async fn sigint_latch_wait_wakes_on_later_sigint() {
    let latch = Arc::new(SigintLatch::spawn());
    let signal = Arc::clone(latch.signal());
    let trigger = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        signal.handle_sigint();
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), latch.wait())
        .await
        .expect("wait resolves after a later SIGINT");
    assert!(latch.triggered());
    trigger.await.expect("trigger task");
}
