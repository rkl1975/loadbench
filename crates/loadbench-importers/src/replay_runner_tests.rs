use super::*;

fn opts(target: &str) -> ReplayOptions {
    ReplayOptions::new(Some(target)).unwrap()
}

fn event(method: &str, url: &str, headers: &[(&str, &str)]) -> ReplayEvent {
    ReplayEvent {
        offset: Duration::ZERO,
        method: method.to_string(),
        url: url.to_string(),
        headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect(),
        body: Some(b"payload".to_vec()),
    }
}

#[test]
fn rebase_keeps_path_and_query_and_target_prefix() {
    let t = Url::parse("http://127.0.0.1:9000").unwrap();
    assert_eq!(
        rebase_url("https://prod.example.com/a/b?x=1&y=2", &t)
            .unwrap()
            .as_str(),
        "http://127.0.0.1:9000/a/b?x=1&y=2"
    );
    assert_eq!(
        rebase_url("/only?q=1", &t).unwrap().as_str(),
        "http://127.0.0.1:9000/only?q=1"
    );
    let prefixed = Url::parse("https://stage.local:8443/api/").unwrap();
    assert_eq!(
        rebase_url("https://prod.example.com/v1/x", &prefixed)
            .unwrap()
            .as_str(),
        "https://stage.local:8443/api/v1/x"
    );
    assert_eq!(
        rebase_url("https://prod.example.com", &t).unwrap().path(),
        "/"
    );
    assert!(rebase_url("not a url", &t).is_err());
}

#[test]
fn rebase_drops_recorded_userinfo_and_fragment() {
    let t = Url::parse("http://127.0.0.1:9000").unwrap();
    let got = rebase_url("https://user:pw@prod.example.com/p#frag", &t).unwrap();
    assert_eq!(got.as_str(), "http://127.0.0.1:9000/p");
}

#[test]
fn default_strips_every_sensitive_header_family() {
    let mut o = opts("http://127.0.0.1:9000");
    o.allow_mutations = true;
    let sensitive = [
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "Set-Cookie",
        "X-Api-Key",
        "X-Auth-Token",
        "x-otlp-key",
        "Anthropic-Api-Key",
        "X-Goog-Api-Key",
        "X-Amz-Security-Token",
        "X-Amz-Date",
        "x-ms-client-principal",
    ];
    let mut headers: Vec<(&str, &str)> = sensitive
        .iter()
        .map(|n| (*n, "dummy-token-for-tests"))
        .collect();
    headers.push(("Accept", "application/json"));
    headers.push(("X-Request-Id", "r-1"));
    headers.push(("Host", "prod.example.com"));
    headers.push(("Content-Length", "7"));
    let ev = event("POST", "https://prod.example.com/p", &headers);

    let mut counters = PrepareCounters::default();
    let req = prepare_request(&ev, &o, &mut counters).unwrap();
    assert_eq!(counters.stripped_headers, sensitive.len() as u64);
    assert_eq!(req.headers.len(), 2);
    assert!(req.headers.contains_key("accept"));
    assert!(req.headers.contains_key("x-request-id"));
    assert!(!req.headers.contains_key("host"), "host is never forwarded");
    assert_eq!(req.body.as_deref(), Some(&b"payload"[..]));

    o.preserve_auth = true;
    let mut kept = PrepareCounters::default();
    let req = prepare_request(&ev, &o, &mut kept).unwrap();
    assert_eq!(kept.stripped_headers, 0);
    for name in sensitive {
        assert!(req.headers.contains_key(name), "{name} must be preserved");
    }
    assert!(!req.headers.contains_key("host"));
}

#[test]
fn default_strips_sensitive_query_params_only() {
    let o = opts("http://127.0.0.1:9000");
    let ev = event(
        "GET",
        "https://prod.example.com/p?page=2&API_KEY=dummy-token-for-tests&token=a&sig=b&key=c&q=x%20y",
        &[],
    );
    let mut counters = PrepareCounters::default();
    let req = prepare_request(&ev, &o, &mut counters).unwrap();
    assert_eq!(counters.stripped_query_params, 4);
    assert_eq!(req.url.query(), Some("page=2&q=x%20y"));

    let only = event("GET", "https://prod.example.com/p?token=a", &[]);
    let req = prepare_request(&only, &o, &mut counters).unwrap();
    assert_eq!(req.url.query(), None);

    let mut keep = opts("http://127.0.0.1:9000");
    keep.preserve_auth = true;
    let mut c2 = PrepareCounters::default();
    let req = prepare_request(&ev, &keep, &mut c2).unwrap();
    assert_eq!(c2.stripped_query_params, 0);
    assert!(req.url.query().unwrap().contains("token=a"));
}

#[test]
fn default_strips_oauth_presign_and_method_override_credentials() {
    let o = opts("http://127.0.0.1:9000");
    let ev = event(
        "GET",
        "https://prod.example.com/p?page=1&access_token=dummy-token-for-tests&X-Amz-Signature=abc&X-Amz-Credential=def&X-Amz-Security-Token=ghi&_method=DELETE",
        &[
            ("Private-Token", "dummy-token-for-tests"),
            ("X-Csrf-Token", "dummy-token-for-tests"),
            ("X-HTTP-Method-Override", "DELETE"),
            ("x-method-override", "PUT"),
            ("Accept", "application/json"),
        ],
    );
    let mut c = PrepareCounters::default();
    let req = prepare_request(&ev, &o, &mut c).unwrap();
    assert_eq!(req.url.query(), Some("page=1"));
    assert_eq!(c.stripped_query_params, 5);
    assert_eq!(c.stripped_headers, 2);
    assert!(req.headers.get("private-token").is_none());
    assert!(req.headers.get("x-csrf-token").is_none());
    assert!(req.headers.get("x-http-method-override").is_none());
    assert!(req.headers.get("x-method-override").is_none());
    assert_eq!(req.headers.get("accept").unwrap(), "application/json");
}

#[test]
fn preserve_auth_still_drops_method_override_headers_and_query_param() {
    let mut o = opts("http://127.0.0.1:9000");
    o.preserve_auth = true;
    let ev = event(
        "GET",
        "https://prod.example.com/items?page=1&token=keep&_method=DELETE&%5Fmethod=PATCH",
        &[
            ("Authorization", "Bearer keep"),
            ("X-HTTP-Method-Override", "DELETE"),
            ("X-HTTP-Method", "PUT"),
            ("X-Method-Override", "PATCH"),
        ],
    );
    let mut c = PrepareCounters::default();
    let req = prepare_request(&ev, &o, &mut c).unwrap();
    assert_eq!(req.url.query(), Some("page=1&token=keep"));
    assert_eq!(c.stripped_query_params, 0);
    assert_eq!(c.stripped_headers, 0);
    assert_eq!(req.headers.get("authorization").unwrap(), "Bearer keep");
    assert!(req.headers.get("x-http-method-override").is_none());
    assert!(req.headers.get("x-http-method").is_none());
    assert!(req.headers.get("x-method-override").is_none());
}

#[test]
fn mutation_gate_blocks_everything_but_get_head_options() {
    let mut o = opts("http://127.0.0.1:9000");
    let mut c = PrepareCounters::default();
    for m in ["POST", "PUT", "PATCH", "DELETE", "PROPFIND"] {
        let ev = event(m, "/x", &[]);
        assert_eq!(
            prepare_request(&ev, &o, &mut c).unwrap_err(),
            PrepareOutcome::SkippedMutation,
            "{m}"
        );
    }
    for m in ["GET", "HEAD", "OPTIONS", "get"] {
        let ev = event(m, "/x", &[]);
        let req = prepare_request(&ev, &o, &mut c).unwrap();
        assert!(req.body.is_none(), "{m} never carries a body");
    }
    o.allow_mutations = true;
    let req = prepare_request(&event("PATCH", "/x", &[]), &o, &mut c).unwrap();
    assert_eq!(req.method, Method::PATCH);
    assert_eq!(req.body.as_deref(), Some(&b"payload"[..]));
}

#[test]
fn recorded_hosts_mode_uses_recorded_authority_and_rejects_origin_form() {
    let mut o = opts("http://127.0.0.1:9000");
    o.replay_recorded_hosts = true;
    let mut c = PrepareCounters::default();
    let req = prepare_request(
        &event("GET", "https://prod.example.com:8443/a?x=1", &[]),
        &o,
        &mut c,
    )
    .unwrap();
    assert_eq!(req.url.as_str(), "https://prod.example.com:8443/a?x=1");
    assert!(matches!(
        prepare_request(&event("GET", "/a", &[]), &o, &mut c),
        Err(PrepareOutcome::Invalid(_))
    ));
}

#[test]
fn options_validate_speed_target_and_in_flight() {
    let mut o = opts("http://127.0.0.1:9000");
    assert!(o.validate().is_ok());
    o.speed = 0.0;
    assert!(o.validate().is_err());
    o.speed = f64::NAN;
    assert!(o.validate().is_err());
    // Extreme speeds would overflow `Duration` arithmetic in the pacer.
    o.speed = 1e-300;
    assert!(o.validate().is_err());
    o.speed = 1e300;
    assert!(o.validate().is_err());
    o.speed = MIN_REPLAY_SPEED;
    assert!(o.validate().is_ok());
    o.speed = MAX_REPLAY_SPEED;
    assert!(o.validate().is_ok());
    o.speed = 2.0;
    o.max_in_flight = 0;
    assert!(o.validate().is_err());
    assert!(ReplayOptions::new(None).unwrap().validate().is_err());
    assert!(opts("ftp://x/").validate().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispatch_lag_includes_max_in_flight_queue_wait() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use loadbench_core::transport::{
        DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportPool,
    };

    struct TempTrace(PathBuf);
    impl Drop for TempTrace {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let trace_path = std::env::temp_dir().join(format!(
        "loadbench-replay-m2-{}-{}.ndjson",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(
        &trace_path,
        "{\"time_iso8601\":\"2024-03-01T12:00:00+00:00\",\"request\":\"GET /one HTTP/1.1\"}\n\
             {\"time_iso8601\":\"2024-03-01T12:00:00+00:00\",\"request\":\"GET /two HTTP/1.1\"}\n",
    )
    .unwrap();
    let trace = TempTrace(trace_path);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let req_count = Arc::new(AtomicUsize::new(0));
    let server_reqs = Arc::clone(&req_count);
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let server_reqs = Arc::clone(&server_reqs);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut pending = Vec::new();
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    pending.extend_from_slice(&buf[..n]);
                    while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        pending.drain(..end + 4);
                        if server_reqs.fetch_add(1, Ordering::SeqCst) == 0 {
                            tokio::time::sleep(Duration::from_millis(70)).await;
                        }
                        if sock
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            });
        }
    });

    let mut options = ReplayOptions::new(Some(&format!("http://{addr}"))).unwrap();
    options.max_in_flight = 1;
    let ssrf = SsrfPolicy {
        allow_loopback: Some(vec![]),
        ..SsrfPolicy::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let shutdown = ShutdownController::new();
    let pool = Arc::new(
        TransportPool::new(TransportConfig::default(), dns, shutdown)
            .unwrap()
            .with_ssrf_policy(ssrf.clone()),
    );
    let limiter = MaxRpsLimiter::new(None);
    let redactor = Redactor::new();

    let summary = run_replay(
        &trace.0,
        ReplayFormat::Ndjson,
        &options,
        pool,
        &ssrf,
        &limiter,
        &redactor,
    )
    .await
    .unwrap();
    server.abort();

    assert_eq!(summary.requests_sent, 2);
    assert_eq!(summary.succeeded, 2);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.policy_throttled, 0);
    assert!(
        summary.dispatch_lag_max_ms >= 40.0,
        "expected max dispatch lag >= 40ms, got {}",
        summary.dispatch_lag_max_ms
    );
    assert!(
        summary.dispatch_lag_p99_ms >= 40.0,
        "expected p99 dispatch lag >= 40ms, got {}",
        summary.dispatch_lag_p99_ms
    );
}

#[test]
fn truncate_utf8_respects_multibyte_char_boundaries_at_200_bytes() {
    // 2-byte UTF-8 character ("é") spanning bytes 199..201.
    let mut s_two = "a".repeat(199);
    s_two.push('é');
    s_two.push_str("tail");
    let t_two = truncate_utf8(&s_two, 200);
    assert!(t_two.len() <= 200);
    assert_eq!(t_two.len(), 199);
    assert_eq!(t_two, &"a".repeat(199));

    // 4-byte UTF-8 character ("🦀") spanning bytes 198..202.
    let mut s_four = "b".repeat(198);
    s_four.push('🦀');
    s_four.push_str("tail");
    let t_four = truncate_utf8(&s_four, 200);
    assert!(t_four.len() <= 200);
    assert_eq!(t_four.len(), 198);
    assert_eq!(t_four, &"b".repeat(198));

    // Multi-byte TransportError formatted string truncates cleanly without panic.
    let err = TransportError::Http(s_four);
    let formatted = err.to_string();
    let truncated = truncate_utf8(&formatted, 200);
    assert!(truncated.len() <= 200);
    assert!(truncated.is_char_boundary(truncated.len()));
}

#[test]
fn error_counts_caps_cardinality_with_overflow_bucket() {
    let mut acc = Accum::default();
    for i in 0..1000 {
        acc.record_error(format!("err-{i}"));
    }
    assert_eq!(acc.error_counts.len(), MAX_ERROR_COUNT_KEYS + 1);
    assert_eq!(
        acc.error_counts.get(ERROR_OVERFLOW_KEY).copied(),
        Some((1000 - MAX_ERROR_COUNT_KEYS) as u64)
    );
    let total: u64 = acc.error_counts.values().sum();
    assert_eq!(total, 1000);

    // Existing keys still increment without hitting overflow.
    acc.record_error("err-0".to_string());
    assert_eq!(acc.error_counts.get("err-0").copied(), Some(2));
    assert_eq!(
        acc.error_counts.get(ERROR_OVERFLOW_KEY).copied(),
        Some((1000 - MAX_ERROR_COUNT_KEYS) as u64)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saturated_max_in_flight_checks_limiter_after_slot_and_honors_shutdown() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use loadbench_core::transport::{
        DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportPool,
    };

    struct TempTrace(PathBuf);
    impl Drop for TempTrace {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    static SEQ: AtomicUsize = AtomicUsize::new(0);

    // Case 1: max_in_flight=1 saturates for ~150ms while max_rps=10 replenishes.
    // Limiter is checked AFTER slot acquisition, so event 2 is NOT shed at t=0.
    let trace_path = std::env::temp_dir().join(format!(
        "loadbench-replay-slot-first-{}-{}.ndjson",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(
        &trace_path,
        "{\"time_iso8601\":\"2024-03-01T12:00:00+00:00\",\"request\":\"GET /one HTTP/1.1\"}\n\
             {\"time_iso8601\":\"2024-03-01T12:00:00+00:00\",\"request\":\"GET /two HTTP/1.1\"}\n",
    )
    .unwrap();
    let trace = TempTrace(trace_path);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let req_count = Arc::new(AtomicUsize::new(0));
    let server_reqs = Arc::clone(&req_count);
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let server_reqs = Arc::clone(&server_reqs);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut pending = Vec::new();
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    pending.extend_from_slice(&buf[..n]);
                    while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        pending.drain(..end + 4);
                        if server_reqs.fetch_add(1, Ordering::SeqCst) == 0 {
                            tokio::time::sleep(Duration::from_millis(160)).await;
                        }
                        if sock
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            });
        }
    });

    let mut options = ReplayOptions::new(Some(&format!("http://{addr}"))).unwrap();
    options.max_in_flight = 1;
    let ssrf = SsrfPolicy {
        allow_loopback: Some(vec![]),
        ..SsrfPolicy::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let shutdown = ShutdownController::new();
    let pool = Arc::new(
        TransportPool::new(TransportConfig::default(), dns, shutdown)
            .unwrap()
            .with_ssrf_policy(ssrf.clone()),
    );
    let limiter = MaxRpsLimiter::new(Some(10));
    let redactor = Redactor::new();

    let summary = run_replay(
        &trace.0,
        ReplayFormat::Ndjson,
        &options,
        pool,
        &ssrf,
        &limiter,
        &redactor,
    )
    .await
    .unwrap();
    server.abort();

    assert_eq!(summary.requests_sent, 2);
    assert_eq!(summary.succeeded, 2);
    assert_eq!(summary.policy_throttled, 0);
    assert_eq!(limiter.policy_throttled_total(), 0);
    assert_eq!(summary.latency.samples, 2);
    assert!(summary.latency.p99_ms >= summary.latency.p50_ms);

    // Case 2: Shutdown triggered while event 2 is awaiting max_in_flight=1 slot
    // stops dispatch without calling limiter.check() for event 2.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server2 = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener2.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if sock.read(&mut buf).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
    });

    let mut options2 = ReplayOptions::new(Some(&format!("http://{addr2}"))).unwrap();
    options2.max_in_flight = 1;
    let dns2 = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let shutdown2 = ShutdownController::new();
    let shutdown_trigger = shutdown2.clone();
    let pool2 = Arc::new(
        TransportPool::new(TransportConfig::default(), dns2, shutdown2)
            .unwrap()
            .with_ssrf_policy(ssrf.clone()),
    );
    let limiter2 = MaxRpsLimiter::new(Some(1));
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        shutdown_trigger.trigger_shutdown();
    });

    let summary2 = run_replay(
        &trace.0,
        ReplayFormat::Ndjson,
        &options2,
        pool2,
        &ssrf,
        &limiter2,
        &redactor,
    )
    .await
    .unwrap();
    server2.abort();

    assert!(summary2.shutdown, "expected shutdown == true");
    assert_eq!(
        summary2.policy_throttled, 0,
        "shutdown during slot wait must not consume limiter token"
    );
    assert_eq!(limiter2.policy_throttled_total(), 0);
}
