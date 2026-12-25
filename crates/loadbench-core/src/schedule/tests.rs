use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use super::utc::UtcDateTime;
use super::*;
use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::{
    DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportError, TransportPool,
};

struct TokioIo(TcpStream);

impl Read for TokioIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = unsafe {
            let mut tbuf = ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                other => return other,
            }
        };
        unsafe { buf.advance(n) };
        Poll::Ready(Ok(()))
    }
}

impl Write for TokioIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[test]
fn cron_parses_wildcards_steps_ranges_lists_and_dow_sunday() {
    let expr = CronExpr::parse("*/15 9-17 1,15 * 0,7").expect("valid cron");
    // 2026-11-29 is Sunday; 09:30 UTC
    // Days from 1970-01-01 to 2026-11-29: let's verify via UtcDateTime
    let ts_match = 1_795_944_600; // 2026-11-29 09:30:00 UTC? Let's check UtcDateTime directly
    let dt = UtcDateTime::from_unix_secs(ts_match).expect("valid timestamp");
    assert_eq!(
        (dt.year, dt.month, dt.day, dt.hour, dt.minute),
        (2026, 11, 29, 9, 30)
    );
    assert_eq!(dt.weekday, 0); // Sunday
    assert!(expr.matches_utc(ts_match));

    // 09:31 does not match */15
    assert!(!expr.matches_utc(ts_match + 60));
    // 18:00 does not match 9-17
    assert!(!expr.matches_utc(ts_match + 9 * 3600));
}

#[test]
fn cron_next_timestamp_and_duration_advance_accurately() {
    let expr = CronExpr::parse("30 14 * * *").expect("valid cron");
    // 2026-11-29 14:29:15 UTC -> next is 2026-11-29 14:30:00 UTC (45s later)
    let now_secs = 1_795_962_555;
    let dt = UtcDateTime::from_unix_secs(now_secs).expect("valid timestamp");
    assert_eq!((dt.hour, dt.minute), (14, 29));
    let next = expr.next_timestamp_after(now_secs).expect("next");
    assert_eq!(next, now_secs + 45);

    let now = UNIX_EPOCH + Duration::from_secs(now_secs);
    let dur = expr.next_duration_after(now).expect("duration");
    assert_eq!(dur, Duration::from_secs(45));

    // If already at 14:30:00, next run is 24h later.
    let next2 = expr.next_timestamp_after(next).expect("next2");
    assert_eq!(next2, next + 86_400);
}

#[test]
fn cron_handles_leap_day_and_rejects_impossible_date() {
    let leap = CronExpr::parse("0 0 29 2 *").expect("valid leap cron");
    // 2026-11-29 00:00:00 UTC -> next Feb 29 is 2028-02-29 00:00:00 UTC
    let next = leap.next_timestamp_after(1_795_910_400).expect("leap next");
    let dt = UtcDateTime::from_unix_secs(next).expect("valid timestamp");
    assert_eq!(
        (dt.year, dt.month, dt.day, dt.hour, dt.minute),
        (2028, 2, 29, 0, 0)
    );

    let impossible = CronExpr::parse("0 0 31 2 *").expect("syntactically valid");
    let err = impossible
        .next_timestamp_after(1_795_910_400)
        .expect_err("Feb 31 never exists");
    assert!(matches!(err, ScheduleError::NoNextRun { .. }));
}

#[test]
fn cron_rejects_invalid_expressions() {
    for bad in [
        "",
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "*/0 * * * *",
        "10-5 * * * *",
        "abc * * * *",
    ] {
        assert!(
            matches!(CronExpr::parse(bad), Err(ScheduleError::InvalidCron { .. })),
            "expected InvalidCron for '{bad}'"
        );
    }
}

#[test]
fn alert_payload_scrubs_secrets_across_formats() {
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let pool =
        TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
    let redactor = Redactor::new();
    redactor.add_global_secret("super_secret_token_999");
    let dispatcher = AlertDispatcher::new(pool, redactor);

    let event = AlertEvent {
        run_id: "run-1".to_string(),
        target: "https://api.example.com?api_key=abc123secret".to_string(),
        timestamp: "2026-11-28T00:00:00Z".to_string(),
        severity: "critical".to_string(),
        reason: "p95 regressed with token super_secret_token_999".to_string(),
        summary: "reqs=100 failed=5".to_string(),
        details: serde_json::json!({
            "Authorization": "Bearer super_secret_token_999",
            "p95_ms": 250.0
        }),
    };

    for fmt in [
        AlertFormat::Generic,
        AlertFormat::Slack,
        AlertFormat::PagerDuty,
    ] {
        let payload = dispatcher.build_payload(fmt, &event).unwrap();
        let serialized = serde_json::to_string(&payload).unwrap();
        assert!(
            !serialized.contains("super_secret_token_999"),
            "secret leaked in {fmt:?}: {serialized}"
        );
        assert!(
            !serialized.contains("abc123secret"),
            "api_key leaked in {fmt:?}: {serialized}"
        );
        assert!(serialized.contains("[REDACTED]"));
    }
}

#[tokio::test]
async fn webhook_dispatcher_posts_to_local_mock_and_blocks_metadata_ssrf() {
    let received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let received_srv = Arc::clone(&received);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let received_conn = Arc::clone(&received_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let received_req = Arc::clone(&received_conn);
                    async move {
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        received_req.lock().await.push(json);
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(stream), svc)
                    .await;
            });
        }
    });

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let policy = SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..SsrfPolicy::default()
    };
    let pool = TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
        .unwrap()
        .with_ssrf_policy(policy);
    let redactor = Redactor::new();
    redactor.add_global_secret("leaked_secret_value_xyz");
    let dispatcher = AlertDispatcher::new(pool, redactor);

    let event = AlertEvent {
        run_id: "run-42".to_string(),
        target: "https://staging.example.com".to_string(),
        timestamp: "2026-11-28T00:00:00Z".to_string(),
        severity: "critical".to_string(),
        reason: "threshold failed: leaked_secret_value_xyz".to_string(),
        summary: "reqs=200 failed=10 err_rate=5.00% p95=120.00ms".to_string(),
        details: serde_json::json!({"p95_ms": 120.0}),
    };

    let url = format!("http://127.0.0.1:{}/hook", addr.port());
    let res = dispatcher
        .send_alert(&url, AlertFormat::Slack, &event)
        .await
        .expect("loopback webhook succeeds");
    assert_eq!(res.status, 200);

    let payloads = received.lock().await;
    assert_eq!(payloads.len(), 1);
    let body_str = serde_json::to_string(&payloads[0]).unwrap();
    assert!(body_str.contains("loadbench SLO Regression Alert"));
    assert!(!body_str.contains("leaked_secret_value_xyz"));
    assert!(body_str.contains("[REDACTED]"));
    drop(payloads);

    // SSRF denial on cloud metadata IP 169.254.169.254
    let ssrf_err = dispatcher
        .send_alert(
            "http://169.254.169.254/latest/meta-data/",
            AlertFormat::Generic,
            &event,
        )
        .await
        .expect_err("metadata CIDR must be blocked by SSRF policy");
    assert!(
        matches!(ssrf_err, ScheduleError::Transport(TransportError::Ssrf(_))),
        "expected TransportError::Ssrf, got {ssrf_err:?}"
    );

    server_task.abort();
}
