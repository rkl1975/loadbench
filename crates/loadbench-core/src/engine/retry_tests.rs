use super::*;
use rand::SeedableRng;
use rand::rngs::StdRng;

#[tokio::test]
async fn retry_503_then_200_increments_reqs_2_retries_1_failed_0() {
    let policy = RetryPolicy {
        statuses: vec![503],
        max_retries: 2,
        backoff: BackoffStrategy::Exponential,
        base_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
    };

    let mut responses = vec![503u16, 200u16].into_iter();
    let res = execute_with_retry(Some(&policy), |_attempt| {
        let status = responses.next().unwrap_or(200);
        async move {
            (
                status,
                AttemptOutcome {
                    status: Some(status),
                    retry_after: None,
                    transport_error: false,
                },
            )
        }
    })
    .await;

    assert_eq!(res.final_output, 200);
    assert_eq!(res.http_reqs_total, 2);
    assert_eq!(res.retries_total, 1);
    assert_eq!(res.http_req_failed, 0);
    assert!(res.evaluate_abort_on);
}

#[tokio::test]
async fn retry_exhausted_marks_final_failure_and_evaluates_abort_on() {
    let policy = RetryPolicy {
        statuses: vec![503],
        max_retries: 2,
        backoff: BackoffStrategy::Fixed,
        base_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
    };

    let res = execute_with_retry(Some(&policy), |_attempt| async {
        (
            503u16,
            AttemptOutcome {
                status: Some(503),
                retry_after: None,
                transport_error: false,
            },
        )
    })
    .await;

    assert_eq!(res.final_output, 503);
    assert_eq!(res.http_reqs_total, 3);
    assert_eq!(res.retries_total, 2);
    assert_eq!(res.http_req_failed, 1);
    assert!(res.evaluate_abort_on);
}

#[test]
fn backoff_full_jitter_and_retry_after_are_capped_at_max_backoff() {
    let policy = RetryPolicy::new(vec![429, 503], 3, BackoffStrategy::Exponential);
    let mut rng = StdRng::seed_from_u64(42);

    for attempt in 0..5 {
        let delay = compute_backoff_delay(&policy, attempt, None, &mut rng);
        assert!(delay <= DEFAULT_MAX_BACKOFF);
    }

    let capped = compute_backoff_delay(&policy, 0, parse_retry_after_seconds("60"), &mut rng);
    assert_eq!(capped, DEFAULT_MAX_BACKOFF);
    assert_eq!(
        parse_retry_after_seconds(" 1 "),
        Some(Duration::from_secs(1))
    );
}
