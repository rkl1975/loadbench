use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use loadbench_core::safety::{OperatorPolicy, Redactor};
use loadbench_report::{ReportError, RunHistoryStore, RunReport};

use super::auth::{MAX_SSE_SESSION_TICKETS, SseTicketStore, sse_cookie_header};
use super::routes::{UiAssets, build_router};
use super::server::{
    DashboardConfig, DashboardState, LiveMetricsEvent, WorkerHealthSnapshot, config_from_args,
};
use super::*;
use axum::body::to_bytes;
use loadbench_report::{
    EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary, SCHEMA_VERSION,
};
use std::collections::BTreeMap;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tower::ServiceExt;

#[test]
fn sse_cookie_is_secure_under_tls_and_carries_max_age_for_sessions() {
    let plain = sse_cookie_header("t1", false, None);
    assert_eq!(
        plain,
        "loadbench_sse=t1; Path=/api/events; HttpOnly; SameSite=Strict"
    );
    let tls = sse_cookie_header("t1", true, None);
    assert!(tls.ends_with("; Secure"), "{tls}");
    let bound = sse_cookie_header("t2", true, Some(42));
    assert!(bound.contains("; Secure"), "{bound}");
    assert!(bound.ends_with("; Max-Age=42"), "{bound}");
}

#[test]
fn sse_session_tickets_expire_with_the_token() {
    let store = SseTicketStore::default();
    let ticket = store.mint(1_000, 900);
    assert!(store.is_valid(&ticket, 999));
    assert!(!store.is_valid(&ticket, 1_000), "expired at exp");
    assert!(!store.is_valid("forged", 999));
    // Minting prunes expired tickets.
    let _ = store.mint(5_000, 2_000);
    assert_eq!(store.tickets.lock().unwrap().len(), 1);
}

#[test]
fn sse_session_store_is_bounded() {
    let store = SseTicketStore::default();
    let first = store.mint(10, 0);
    for i in 0..MAX_SSE_SESSION_TICKETS {
        let _ = store.mint(100 + i64::try_from(i).unwrap(), 0);
    }
    assert_eq!(store.tickets.lock().unwrap().len(), MAX_SSE_SESSION_TICKETS);
    assert!(!store.is_valid(&first, 1), "soonest-expiring evicted");
}

fn sample_report(run_id: &str, ts: &str, rps: f64, p95: f64) -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: run_id.to_string(),
        timestamp: ts.to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 10.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth::default(),
        summary: RunSummary {
            http_reqs_total: 1000,
            http_req_failed: 5,
            error_rate: 0.005,
            rps,
            iterations_total: 1000,
            retries_total: 0,
            http_req_duration_ms: LatencyStats {
                samples: 1000,
                min: 2.0,
                mean: 18.0,
                p50: 12.0,
                p90: 40.0,
                p95,
                p99: p95 * 1.5,
                max: 120.0,
            },
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: Vec::new(),
        errors: Vec::new(),
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

fn loopback_state(runs_dir: PathBuf, max_rps: Option<u64>) -> DashboardState {
    let bind: SocketAddr = "127.0.0.1:9090".parse().unwrap();
    let cfg = DashboardConfig {
        bind,
        runs_dir,
        bearer_token: None,
        allowed_hosts: DashboardConfig::default_hosts(bind),
        allowed_origins: DashboardConfig::default_origins(bind, false),
        policy: OperatorPolicy {
            max_rps,
            ..OperatorPolicy::default()
        },
        tls: None,
        allow_insecure_http: false,
        oidc: None,
    };
    DashboardState::try_new(cfg).expect("loopback DashboardState::try_new")
}

#[test]
fn non_loopback_without_bearer_auth_exits_3() {
    let args = UiArgs {
        bind: "0.0.0.0:9090".parse().unwrap(),
        runs_dir: None,
        bearer_token: None,
        allow_hosts: Vec::new(),
        allow_origins: Vec::new(),
        policy: None,
        max_rps: None,
        max_in_flight: None,
        ..UiArgs::default()
    };
    assert_eq!(execute_ui(&args), ExitCode::from(3));
}

#[test]
fn ipv4_mapped_ipv6_binds_are_canonicalized_before_loopback_check() {
    let cfg_for = |bind: &str, token: Option<&str>| DashboardConfig {
        bind: bind.parse().unwrap(),
        runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
        bearer_token: token.map(str::to_string),
        allowed_hosts: Vec::new(),
        allowed_origins: Vec::new(),
        policy: OperatorPolicy::default(),
        tls: None,
        // M9 #148: non-loopback also needs TLS; opt out so this test isolates the
        // loopback canonicalization + bearer requirement.
        allow_insecure_http: true,
        oidc: None,
    };
    assert!(
        cfg_for("[::ffff:127.0.0.1]:9090", None)
            .validate_bind_and_auth()
            .is_ok()
    );
    assert!(cfg_for("[::1]:9090", None).validate_bind_and_auth().is_ok());
    assert!(
        cfg_for("127.0.0.1:9090", None)
            .validate_bind_and_auth()
            .is_ok()
    );
    assert!(
        cfg_for("[::ffff:10.0.0.1]:9090", None)
            .validate_bind_and_auth()
            .is_err()
    );
    assert!(
        cfg_for("[::ffff:10.0.0.1]:9090", Some("  "))
            .validate_bind_and_auth()
            .is_err()
    );
    assert!(
        cfg_for("[::ffff:10.0.0.1]:9090", Some("tok-dummy"))
            .validate_bind_and_auth()
            .is_ok()
    );
    assert!(cfg_for("[::]:9090", None).validate_bind_and_auth().is_err());
    assert!(
        cfg_for("0.0.0.0:9090", None)
            .validate_bind_and_auth()
            .is_err()
    );
}

#[test]
fn ui_mode_flags_are_gated() {
    let tui_only = UiArgs {
        tui: true,
        ..UiArgs::default()
    };
    assert_eq!(execute_ui(&tui_only), ExitCode::from(3));
    let attach_plain = UiArgs {
        attach: Some("http://127.0.0.1:1".to_string()),
        ..UiArgs::default()
    };
    // Without `cluster` the flag is unsupported; with it, plaintext is refused. Both exit 3.
    assert_eq!(execute_ui(&attach_plain), ExitCode::from(3));
    let attach_no_creds = UiArgs {
        attach: Some("https://127.0.0.1:1".to_string()),
        ..UiArgs::default()
    };
    assert_eq!(execute_ui(&attach_no_creds), ExitCode::from(3));
}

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

#[test]
fn non_loopback_with_bearer_auth_passes_config_validation() {
    let args = UiArgs {
        bind: "0.0.0.0:9090".parse().unwrap(),
        runs_dir: Some(PathBuf::from("/tmp/runs")),
        bearer_token: Some("super-secret-token".to_string()),
        allow_hosts: Vec::new(),
        allow_origins: Vec::new(),
        policy: None,
        max_rps: None,
        max_in_flight: None,
        ..UiArgs::default()
    };
    // M9 #148: a non-loopback bind also needs TLS or an explicit plain-HTTP opt-in.
    let err = config_from_args(&args).unwrap_err();
    assert!(err.contains("--tls-cert"), "{err}");
    let args = UiArgs {
        allow_insecure_http: true,
        ..args
    };
    assert!(config_from_args(&args).is_ok());
}

#[tokio::test]
async fn embedded_assets_and_persisted_runs_and_history() {
    let temp_dir = std::env::temp_dir().join(format!("lb_ui_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();

    let r1 = sample_report("run-1", "2026-11-27T10:00:00Z", 250.0, 35.0);
    let r2 = sample_report("run-2", "2026-11-27T11:00:00Z", 420.0, 28.0);
    let redactor = Redactor::new();
    std::fs::write(
        temp_dir.join("run1.json"),
        r1.to_json_string(&redactor).unwrap(),
    )
    .unwrap();
    std::fs::write(
        temp_dir.join("run2.json"),
        r2.to_json_string(&redactor).unwrap(),
    )
    .unwrap();

    let app = build_router(loopback_state(temp_dir.clone(), None));

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = String::from_utf8(
        to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("loadbench"));
    assert!(!html.contains("https://cdn"));
    assert!(!html.contains("http://cdn"));

    let runs_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/runs")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(runs_res.status(), StatusCode::OK);
    let runs_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(runs_res.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(runs_json["runs"].as_array().unwrap().len(), 2);
    assert_eq!(runs_json["runs"][0]["run_id"], "run-1");
    assert_eq!(runs_json["runs"][1]["run_id"], "run-2");

    let hist_res = app
        .oneshot(
            Request::builder()
                .uri("/api/history")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hist_res.status(), StatusCode::OK);
    let hist_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(hist_res.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(hist_json["trends"].as_array().unwrap().len(), 2);

    let _ = std::fs::remove_dir_all(&temp_dir);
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
async fn bearer_auth_enforced_when_configured() {
    let bind: SocketAddr = "0.0.0.0:9090".parse().unwrap();
    let cfg = DashboardConfig {
        bind,
        runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
        bearer_token: Some("tok_secret".to_string()),
        allowed_hosts: DashboardConfig::default_hosts(bind),
        allowed_origins: DashboardConfig::default_origins(bind, false),
        policy: OperatorPolicy::default(),
        tls: None,
        allow_insecure_http: false,
        oidc: None,
    };
    let app = build_router(DashboardState::try_new(cfg).expect("bearer auth DashboardState"));

    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/runs")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let auth_ok = app
        .oneshot(
            Request::builder()
                .uri("/api/runs")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::AUTHORIZATION, "Bearer tok_secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_ok.status(), StatusCode::OK);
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

#[tokio::test]
async fn trends_tagging_pin_baseline_and_csrf_protection() {
    let temp_dir = std::env::temp_dir().join(format!("lb_ui_store_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();

    let mut r1 = sample_report("run-1", "2026-11-27T10:00:00Z", 250.0, 35.0);
    r1.target = "https://svc-a.example.com".to_string();
    let mut r2 = sample_report("run-2", "2026-11-27T11:00:00Z", 420.0, 28.0);
    r2.target = "https://svc-b.example.com".to_string();

    let redactor = Redactor::new();
    {
        let mut store = RunHistoryStore::open(&temp_dir, &redactor).unwrap();
        store.upsert_run(&r1, &redactor).unwrap();
        store.upsert_run(&r2, &redactor).unwrap();
    }

    let state = loopback_state(temp_dir.clone(), None);
    let csrf = (*state.csrf_token).clone();
    let app = build_router(state);

    // 1. Missing CSRF on tag and pin-baseline -> 403
    let no_csrf_tag = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/runs/run-1/tag")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::ORIGIN, "http://127.0.0.1:9090")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"tags":["smoke"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_tag.status(), StatusCode::FORBIDDEN);

    let no_csrf_pin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/runs/run-1/pin-baseline")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::ORIGIN, "http://127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_pin.status(), StatusCode::FORBIDDEN);

    // 2. Disallowed Origin on tag -> 403
    let bad_origin_tag = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/runs/run-1/tag")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::ORIGIN, "https://attacker.example")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"tags":["smoke"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin_tag.status(), StatusCode::FORBIDDEN);

    // 3. Valid CSRF tag -> 200
    let tag_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/runs/run-1/tag")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::ORIGIN, "http://127.0.0.1:9090")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"tags":["smoke","v1"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tag_ok.status(), StatusCode::OK);

    // 4. Valid CSRF pin-baseline -> 200
    let pin_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/runs/run-2/pin-baseline")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::ORIGIN, "http://127.0.0.1:9090")
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pin_ok.status(), StatusCode::OK);

    // 5. Missing run -> 404
    let missing_pin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/runs/does-not-exist/pin-baseline")
                .header(header::HOST, "127.0.0.1:9090")
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_pin.status(), StatusCode::NOT_FOUND);

    // 6. Query /api/trends filtered by tag and target
    let trends_tag = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/trends?tag=smoke")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trends_tag.status(), StatusCode::OK);
    let trends_tag_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(trends_tag.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(trends_tag_json["trends"].as_array().unwrap().len(), 1);
    assert_eq!(trends_tag_json["trends"][0]["run_id"], "run-1");
    assert_eq!(trends_tag_json["pinned_baseline"], "run-2");

    let trends_target = app
        .oneshot(
            Request::builder()
                .uri("/api/trends?target=https%3A%2F%2Fsvc-b.example.com")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trends_target.status(), StatusCode::OK);
    let trends_target_json: serde_json::Value = serde_json::from_slice(
        &to_bytes(trends_target.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(trends_target_json["trends"].as_array().unwrap().len(), 1);
    assert_eq!(trends_target_json["trends"][0]["run_id"], "run-2");
    assert_eq!(trends_target_json["trends"][0]["is_baseline"], true);

    // 7. Reload fresh router/store from disk and verify persistence
    let reloaded_app = build_router(loopback_state(temp_dir.clone(), None));
    let runs_res = reloaded_app
        .oneshot(
            Request::builder()
                .uri("/api/runs")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(runs_res.status(), StatusCode::OK);
    let runs_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(runs_res.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(runs_json["pinned_baseline"], "run-2");
    assert_eq!(
        runs_json["runs"][0]["tags"],
        serde_json::json!(["smoke", "v1"])
    );
    assert_eq!(runs_json["runs"][1]["is_baseline"], true);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn try_new_and_execute_ui_fail_loudly_on_invalid_runs_dir_or_corrupt_index() {
    let base = std::env::temp_dir().join(format!("lb_ui_fail_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&base).unwrap();

    let make_args = |runs_dir: PathBuf| UiArgs {
        bind: "127.0.0.1:0".parse().unwrap(),
        runs_dir: Some(runs_dir),
        bearer_token: None,
        allow_hosts: Vec::new(),
        allow_origins: Vec::new(),
        policy: None,
        max_rps: None,
        max_in_flight: None,
        ..UiArgs::default()
    };

    // 1. Corrupt history-index.json
    let corrupt_dir = base.join("corrupt");
    std::fs::create_dir_all(&corrupt_dir).unwrap();
    std::fs::write(corrupt_dir.join("history-index.json"), "{not json").unwrap();
    let cfg = config_from_args(&make_args(corrupt_dir.clone())).unwrap();
    assert!(matches!(
        DashboardState::try_new(cfg),
        Err(ReportError::Json(_))
    ));
    assert_eq!(execute_ui(&make_args(corrupt_dir)), ExitCode::from(3));

    // 2. Unsupported schema_version
    let bad_schema_dir = base.join("bad_schema");
    std::fs::create_dir_all(&bad_schema_dir).unwrap();
    std::fs::write(
        bad_schema_dir.join("history-index.json"),
        r#"{"schema_version":"99.0","runs":[]}"#,
    )
    .unwrap();
    let cfg = config_from_args(&make_args(bad_schema_dir.clone())).unwrap();
    assert!(matches!(
        DashboardState::try_new(cfg),
        Err(ReportError::UnsupportedSchemaVersion(ref v)) if v == "99.0"
    ));
    assert_eq!(execute_ui(&make_args(bad_schema_dir)), ExitCode::from(3));

    // 3. Regular file passed as --runs-dir
    let file_runs_dir = base.join("not-a-directory");
    std::fs::write(&file_runs_dir, "plain file").unwrap();
    let cfg = config_from_args(&make_args(file_runs_dir.clone())).unwrap();
    assert!(matches!(
        DashboardState::try_new(cfg),
        Err(ReportError::Io(_))
    ));
    assert_eq!(execute_ui(&make_args(file_runs_dir)), ExitCode::from(3));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn embedded_index_html_avoids_unsafe_innerhtml_and_includes_escape_helper() {
    let asset = UiAssets::get("index.html").expect("index.html embedded");
    let html = std::str::from_utf8(asset.data.as_ref()).expect("valid UTF-8 index.html");
    assert!(html.contains("function escapeHtml("));
    assert!(html.contains("document.createElement("));
    assert!(html.contains(".textContent"));
    assert!(!html.contains("innerHTML"));
    assert!(!html.contains("${w."));
    assert!(!html.contains("${r."));
    assert!(!html.contains("${t}"));
}

#[test]
fn embedded_index_html_meets_a11y_and_session_gating_requirements() {
    let asset = UiAssets::get("index.html").expect("index.html embedded");
    let html = std::str::from_utf8(asset.data.as_ref()).expect("valid UTF-8 index.html");

    // Low-6: <main> landmark placed between </header> and <footer>
    let header_end = html.find("</header>").expect("</header>");
    let main_start = html.find("<main>").expect("<main>");
    let main_end = html.find("</main>").expect("</main>");
    let footer_start = html.find("<footer>").expect("<footer>");
    assert!(header_end < main_start && main_start < main_end && main_end < footer_start);

    // Low-6: #btn-refresh-history has type="button"
    let btn_idx = html
        .find("id=\"btn-refresh-history\"")
        .expect("#btn-refresh-history");
    let btn_open = html[..btn_idx].rfind("<button").expect("<button");
    let btn_close = btn_idx + html[btn_idx..].find('>').expect(">");
    assert!(
        html[btn_open..btn_close].contains("type=\"button\""),
        "#btn-refresh-history must declare type=\"button\""
    );

    // Low-6: #history-feedback is a polite status live region
    let hist_fb_idx = html
        .find("id=\"history-feedback\"")
        .expect("#history-feedback");
    let hist_fb_close = hist_fb_idx + html[hist_fb_idx..].find('>').expect(">");
    let hist_fb_tag = &html[hist_fb_idx..hist_fb_close];
    assert!(hist_fb_tag.contains("role=\"status\""));
    assert!(hist_fb_tag.contains("aria-live=\"polite\""));

    // Low-6: Historical Runs table uses aria-label, table-wrap, and scope="col" on all 10 <th>
    assert!(html.contains("<table aria-label=\"Historical runs\">"));
    let hist_body_idx = html.find("id=\"history-body\"").expect("#history-body");
    let hist_thead_start = html[..hist_body_idx].rfind("<thead>").expect("<thead>");
    let hist_thead_end = html[..hist_body_idx].rfind("</thead>").expect("</thead>");
    let hist_thead = &html[hist_thead_start..hist_thead_end];
    assert!(!hist_thead.contains("<th>"), "bare <th> without scope=col");
    assert_eq!(hist_thead.matches("<th scope=\"col\">").count(), 10);

    // Low-6: invalid RPS click handler surfaces error in #control-feedback
    let scale_start = html
        .find("getElementById('btn-scale')")
        .expect("btn-scale listener");
    let scale_end = scale_start
        + html[scale_start..]
            .find("getElementById('btn-pause')")
            .expect("btn-pause listener");
    let scale_block = &html[scale_start..scale_end];
    assert!(scale_block.contains("control-feedback"));
    assert!(scale_block.contains("Number.isInteger"));

    // Medium-7: initSession returns boolean, surfaces errors, and gates connectSse()
    let init_start = html
        .find("async function initSession()")
        .expect("initSession");
    let init_end = init_start
        + html[init_start..]
            .find("function renderPolyline(")
            .expect("renderPolyline");
    let init_block = &html[init_start..init_end];
    assert!(init_block.contains("return false;"));
    assert!(init_block.contains("return true;"));
    assert!(init_block.contains("control-feedback"));

    let startup_idx = html
        .find("initSession().then((ok)")
        .expect("gated startup initSession().then((ok)");
    let startup_tail = &html[startup_idx..];
    let if_ok = startup_tail.find("if (ok)").expect("if (ok)");
    let sse_call = startup_tail.find("connectSse()").expect("connectSse()");
    assert!(if_ok < sse_call);
}
