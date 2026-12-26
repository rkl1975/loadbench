use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use loadbench_core::safety::OperatorPolicy;
use tower::ServiceExt;

use super::super::auth::{MAX_SSE_SESSION_TICKETS, SseTicketStore, sse_cookie_header};
use super::super::routes::build_router;
use super::super::server::{DashboardConfig, DashboardState, config_from_args};
use super::super::{UiArgs, execute_ui};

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
    assert_eq!(store.expiry(&ticket, 999), Some(1_000));
    assert_eq!(store.expiry(&ticket, 1_000), None, "expired at exp");
    assert_eq!(store.expiry("forged", 999), None);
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
    assert_eq!(store.expiry(&first, 1), None, "soonest-expiring evicted");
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
async fn host_and_http2_authority_validation() {
    use axum::http::Version;

    let bind: SocketAddr = "127.0.0.1:9090".parse().unwrap();
    let cfg = DashboardConfig {
        bind,
        runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
        bearer_token: None,
        allowed_hosts: DashboardConfig::default_hosts(bind),
        allowed_origins: DashboardConfig::default_origins(bind, false),
        policy: OperatorPolicy::default(),
        tls: None,
        allow_insecure_http: false,
        oidc: None,
    };
    let app = build_router(DashboardState::try_new(cfg).expect("DashboardState"));

    let call = |req: Request<Body>| {
        let app = app.clone();
        async move { app.oneshot(req).await.unwrap().status() }
    };

    // HTTP/2 and HTTP/3 with allowlisted :authority and no Host header succeed.
    for ver in [Version::HTTP_2, Version::HTTP_3] {
        assert_eq!(
            call(
                Request::builder()
                    .version(ver)
                    .uri("https://127.0.0.1:9090/api/runs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await,
            StatusCode::OK
        );
    }

    // HTTP/2 missing both Host and :authority fails with 403.
    assert_eq!(
        call(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("/api/runs")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // HTTP/2 disallowed :authority fails with 403.
    assert_eq!(
        call(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("https://evil.example:9090/api/runs")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // HTTP/2 mismatched :authority and Host fails with 403.
    assert_eq!(
        call(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("https://evil.example:9090/api/runs")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // HTTP/2 duplicate Host keeps 400 BAD_REQUEST.
    assert_eq!(
        call(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("https://127.0.0.1:9090/api/runs")
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
        StatusCode::BAD_REQUEST
    );

    // HTTP/1.1 absolute-form URI without Host fails with 403; mismatched Host fails with 403; matching succeeds.
    assert_eq!(
        call(
            Request::builder()
                .version(Version::HTTP_11)
                .uri("http://127.0.0.1:9090/api/runs")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            Request::builder()
                .version(Version::HTTP_11)
                .uri("http://evil.example:9090/api/runs")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            Request::builder()
                .version(Version::HTTP_11)
                .uri("http://127.0.0.1:9090/api/runs")
                .header(header::HOST, "127.0.0.1:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
        StatusCode::OK
    );
}

#[test]
fn ui_args_and_dashboard_config_redact_bearer_token_in_debug() {
    let secret = "synthetic-ui-debug-tok";
    let args = UiArgs {
        bearer_token: Some(secret.to_string()),
        ..UiArgs::default()
    };
    let cfg = DashboardConfig {
        bind: "127.0.0.1:9090".parse().unwrap(),
        runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
        bearer_token: Some(secret.to_string()),
        allowed_hosts: vec!["dash.internal".to_string()],
        allowed_origins: Vec::new(),
        policy: OperatorPolicy::default(),
        tls: None,
        allow_insecure_http: false,
        oidc: None,
    };
    for out in [
        format!("{args:?}"),
        format!("{args:#?}"),
        format!("{cfg:?}"),
        format!("{cfg:#?}"),
    ] {
        assert!(!out.contains(secret), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
        assert!(out.contains("127.0.0.1:9090"), "{out}");
    }
}
