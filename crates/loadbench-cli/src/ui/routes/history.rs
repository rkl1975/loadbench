use axum::Json;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Response, StatusCode};
use axum::response::IntoResponse;
use loadbench_core::safety::Redactor;
use loadbench_report::{ReportError, RunHistoryStore, TrendPoint, TrendQuery};
use serde::{Deserialize, Serialize};

use super::super::auth::{csrf_forbidden_response, is_valid_csrf, json_error_response};
use super::super::server::{DashboardState, RunSummaryEntry};

#[derive(Serialize)]
pub(super) struct RunsResponse {
    runs: Vec<RunSummaryEntry>,
    pinned_baseline: Option<String>,
}

#[derive(Serialize)]
pub(super) struct HistoryResponse {
    runs: Vec<RunSummaryEntry>,
    trends: Vec<TrendPoint>,
    pinned_baseline: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct TrendQueryParams {
    target: Option<String>,
    tag: Option<String>,
}

#[derive(Serialize)]
pub(super) struct TrendsResponse {
    trends: Vec<TrendPoint>,
    pinned_baseline: Option<String>,
    targets: Vec<String>,
    tags: Vec<String>,
}

pub(super) async fn get_runs(State(state): State<DashboardState>) -> Json<RunsResponse> {
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    let runs = build_run_summary_entries(&store, &state.redactor);
    let pinned_baseline = store.pinned_baseline_id().map(str::to_string);
    Json(RunsResponse {
        runs,
        pinned_baseline,
    })
}

pub(super) async fn get_history(State(state): State<DashboardState>) -> Json<HistoryResponse> {
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    let runs = build_run_summary_entries(&store, &state.redactor);
    let trends = store.query_trends(&TrendQuery::default());
    let pinned_baseline = store.pinned_baseline_id().map(str::to_string);
    Json(HistoryResponse {
        runs,
        trends,
        pinned_baseline,
    })
}

pub(super) async fn get_trends(
    State(state): State<DashboardState>,
    Query(params): Query<TrendQueryParams>,
) -> Json<TrendsResponse> {
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    let trends = store.query_trends(&TrendQuery {
        target: params.target,
        tag: params.tag,
    });
    let pinned_baseline = store.pinned_baseline_id().map(str::to_string);
    let targets = store.distinct_targets();
    let tags = store.distinct_tags();
    Json(TrendsResponse {
        trends,
        pinned_baseline,
        targets,
        tags,
    })
}

#[derive(Deserialize)]
pub(super) struct TagRunRequest {
    tags: Vec<String>,
}

#[derive(Serialize)]
struct TagRunResponse {
    status: &'static str,
    run_id: String,
    tags: Vec<String>,
}

pub(super) async fn post_tag_run(
    State(state): State<DashboardState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<TagRunRequest>,
) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    match store.tag_run(&id, req.tags) {
        Ok(entry) => Json(TagRunResponse {
            status: "ok",
            run_id: entry.run_id,
            tags: entry.tags,
        })
        .into_response(),
        Err(ReportError::RunNotFound(msg)) => {
            json_error_response(StatusCode::NOT_FOUND, "not_found", &msg, false)
        }
        Err(err) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
            &err.to_string(),
            false,
        ),
    }
}

#[derive(Serialize)]
struct PinBaselineResponse {
    status: &'static str,
    pinned_baseline: String,
}

pub(super) async fn post_pin_baseline(
    State(state): State<DashboardState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    match store.pin_baseline(&id) {
        Ok(entry) => Json(PinBaselineResponse {
            status: "ok",
            pinned_baseline: entry.run_id,
        })
        .into_response(),
        Err(ReportError::RunNotFound(msg)) => {
            json_error_response(StatusCode::NOT_FOUND, "not_found", &msg, false)
        }
        Err(err) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
            &err.to_string(),
            false,
        ),
    }
}

fn build_run_summary_entries(store: &RunHistoryStore, redactor: &Redactor) -> Vec<RunSummaryEntry> {
    let pinned_id = store.pinned_baseline_id();
    let mut runs = Vec::new();
    for entry in store.list_runs() {
        let Ok(report) = store.load_report(&entry.run_id, redactor) else {
            continue;
        };
        runs.push(RunSummaryEntry {
            file: entry.file.clone(),
            run_id: entry.run_id.clone(),
            timestamp: entry.timestamp.clone(),
            target: entry.target.clone(),
            duration_secs: entry.duration_secs,
            total_requests: entry.total_requests,
            failed_requests: entry.failed_requests,
            error_rate: entry.error_rate,
            rps: entry.rps,
            p50_ms: entry.p50_ms,
            p95_ms: entry.p95_ms,
            p99_ms: entry.p99_ms,
            thresholds_passed: entry.thresholds_passed,
            tags: entry.tags.clone(),
            is_baseline: pinned_id == Some(entry.run_id.as_str()),
            report,
        });
    }
    runs
}
