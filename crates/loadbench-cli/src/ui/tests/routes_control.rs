use std::net::SocketAddr;
use std::path::PathBuf;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use loadbench_core::safety::OperatorPolicy;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tower::ServiceExt;

use super::super::routes::build_router;
use super::super::server::{
    DashboardConfig, DashboardState, LiveMetricsEvent, WorkerHealthSnapshot,
};
use super::loopback_state;

#[tokio::test]
async fn sse_cookie_from_session_authenticates_only_the_event_stream() {
    let bind: SocketAddr = "0.0.0.0:9090".parse().unwrap();
    let cfg = DashboardConfig {
        bind,
        runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
        bearer_token: Some("tok-dummy-ui".to_string()),
        allowed_hosts: DashboardConfig::default_hosts(bind),
        allowed_origins: DashboardConfig::default_origins(bind, false),
        policy: OperatorPolicy::default(),
        tls: None,
        allow_insecure_http: false,
        oidc: None,
    };
    let app = build_router(DashboardState::try_new(cfg).unwrap());
    let get = |uri: &str, auth: Option<&str>, cookie: Option<&str>| {
        let mut b = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:9090");
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(Body::empty()).unwrap()
    };

    // Static shell is public (token travels in the URL fragment); APIs are not.
    let index = app.clone().oneshot(get("/", None, None)).await.unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    let events = app
        .clone()
        .oneshot(get("/api/events", None, None))
        .await
        .unwrap();
    assert_eq!(events.status(), StatusCode::UNAUTHORIZED);
    let bad_cookie = app
        .clone()
        .oneshot(get("/api/events", None, Some("loadbench_sse=forged")))
        .await
        .unwrap();
    assert_eq!(bad_cookie.status(), StatusCode::UNAUTHORIZED);

    let session = app
        .clone()
        .oneshot(get("/api/session", Some("Bearer tok-dummy-ui"), None))
        .await
        .unwrap();
    assert_eq!(session.status(), StatusCode::OK);
    let set_cookie = session
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/api/events"));
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(session.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["mode"], "local");
    assert_eq!(body["controls"]["pause"], true);
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    let sse_ok = app
        .clone()
        .oneshot(get(
            "/api/events",
            None,
            Some(&format!("a=b; {cookie_pair}")),
        ))
        .await
        .unwrap();
    assert_eq!(sse_ok.status(), StatusCode::OK);
    // The cookie never substitutes for the bearer token on other routes.
    let runs_cookie = app
        .oneshot(get("/api/runs", None, Some(&cookie_pair)))
        .await
        .unwrap();
    assert_eq!(runs_cookie.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn local_pause_resume_require_csrf_and_an_active_run() {
    let state = loopback_state(PathBuf::from("/tmp/nonexistent-runs-dir"), None);
    let csrf = (*state.csrf_token).clone();
    let live = state.clone();
    let app = build_router(state);
    let post = |uri: &str, csrf: Option<&str>| {
        let mut b = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, "127.0.0.1:9090")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(c) = csrf {
            b = b.header("x-csrf-token", c);
        }
        b.body(Body::from("{}")).unwrap()
    };
    let no_csrf = app.clone().oneshot(post("/api/pause", None)).await.unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    let idle = app
        .clone()
        .oneshot(post("/api/pause", Some(&csrf)))
        .await
        .unwrap();
    assert_eq!(idle.status(), StatusCode::CONFLICT);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(idle.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["error"], "no_active_run");

    live.publish_metrics(LiveMetricsEvent {
        status: "running".to_string(),
        ..LiveMetricsEvent::default()
    })
    .await;
    let paused = app
        .clone()
        .oneshot(post("/api/pause", Some(&csrf)))
        .await
        .unwrap();
    assert_eq!(paused.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(paused.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["action"], "PAUSE");
    assert!(body["delivered_workers"].is_null());
    assert_eq!(live.live_metrics.read().await.status, "paused");
    assert!(live.live_metrics.read().await.paused);

    let resumed = app.oneshot(post("/api/resume", Some(&csrf))).await.unwrap();
    assert_eq!(resumed.status(), StatusCode::OK);
    assert_eq!(live.live_metrics.read().await.status, "running");
    assert!(!live.live_metrics.read().await.paused);
}

#[tokio::test]
async fn host_origin_bearer_csrf_and_policy_clamping() {
    let state = loopback_state(PathBuf::from("/tmp/nonexistent-runs-dir"), Some(500));
    let csrf = (*state.csrf_token).clone();
    let app = build_router(state);

    // 1. Disallowed Host -> 403
    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "evil.example:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    // 2. Disallowed Origin -> 403
    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scale")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::ORIGIN, "https://attacker.example")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"rate_per_sec":100}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // 3. Missing CSRF token on SCALE_RATE -> 403
    let no_csrf_scale = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scale")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::ORIGIN, "http://127.0.0.1:9090")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"rate_per_sec":100}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_scale.status(), StatusCode::FORBIDDEN);

    // 4. Missing CSRF token on STOP -> 403
    let no_csrf_stop = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/stop")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_stop.status(), StatusCode::FORBIDDEN);

    // 5. Authorized SCALE_RATE above policy ceiling -> clamped to 500
    let scale_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scale")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::ORIGIN, "http://127.0.0.1:9090")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"rate_per_sec":2500}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scale_ok.status(), StatusCode::OK);
    let scale_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(scale_ok.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(scale_json["applied_rps"], 500);
    assert_eq!(scale_json["clamped"], true);

    // 6. Authorized STOP -> 200
    let stop_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/stop")
                .header(header::HOST, "127.0.0.1:9090")
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stop_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn sse_live_metrics_stream_delivers_initial_and_updated_events() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = DashboardConfig {
        bind: addr,
        runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
        bearer_token: None,
        allowed_hosts: DashboardConfig::default_hosts(addr),
        allowed_origins: DashboardConfig::default_origins(addr, false),
        policy: OperatorPolicy::default(),
        tls: None,
        allow_insecure_http: false,
        oidc: None,
    };
    let state = DashboardState::try_new(cfg).expect("sse DashboardState");
    let state_for_pub = state.clone();
    let app = build_router(state);

    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
        addr.port()
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut saw_content_type = false;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap();
        assert!(n > 0);
        if line
            .to_ascii_lowercase()
            .starts_with("content-type: text/event-stream")
        {
            saw_content_type = true;
        }
        if line == "\r\n" {
            break;
        }
    }
    assert!(saw_content_type);

    // Read initial SSE event
    let mut got_initial = false;
    for _ in 0..10 {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.starts_with("data:") && line.contains("\"status\":\"idle\"") {
            got_initial = true;
            break;
        }
    }
    assert!(got_initial);

    // Publish a live metrics update and verify SSE stream receives it
    state_for_pub
        .publish_metrics(LiveMetricsEvent {
            timestamp_ms: 12345,
            run_id: Some("live-run-1".to_string()),
            status: "running".to_string(),
            rps: 333.5,
            target_rps: 400,
            p50_ms: 10.0,
            p95_ms: 25.0,
            p99_ms: 50.0,
            error_rate: 0.0,
            active_workers: 2,
            workers: vec![WorkerHealthSnapshot {
                worker_id: "w-1".to_string(),
                state: "active".to_string(),
                rps: 166.7,
                last_heartbeat_ms: 12,
                active_vus: 3,
                sent_requests: 9,
                finished: false,
            }],
            ..LiveMetricsEvent::default()
        })
        .await;

    let mut got_update = false;
    for _ in 0..10 {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.starts_with("data:") && line.contains("\"live-run-1\"") {
            got_update = true;
            break;
        }
    }
    assert!(got_update);

    server.abort();
}
