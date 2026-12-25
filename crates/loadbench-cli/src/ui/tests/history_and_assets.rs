use std::path::PathBuf;
use std::process::ExitCode;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use loadbench_core::safety::Redactor;
use loadbench_report::{ReportError, RunHistoryStore};
use tower::ServiceExt;

use super::super::routes::{build_router, embedded_asset};
use super::super::server::{DashboardState, config_from_args};
use super::super::{UiArgs, execute_ui};
use super::{loopback_state, sample_report};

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
    let (_mime, bytes) = embedded_asset("index.html").expect("index.html embedded");
    let html = std::str::from_utf8(bytes).expect("valid UTF-8 index.html");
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
    let (_mime, bytes) = embedded_asset("index.html").expect("index.html embedded");
    let html = std::str::from_utf8(bytes).expect("valid UTF-8 index.html");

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
