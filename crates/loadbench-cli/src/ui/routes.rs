//! Axum router, embedded asset serving, SSE stream, and API/control handlers for `loadbench ui`.

mod assets;
mod control;
mod history;
mod session_sse;

use std::sync::Arc;

use axum::Router;
use axum::routing::{get, post};

#[cfg(test)]
pub(super) use assets::embedded_asset;
use assets::{serve_asset, serve_index};
#[cfg(feature = "cluster")]
pub use control::ControlError;
use control::{post_pause, post_resume, post_scale, post_stop};
use history::{get_history, get_runs, get_trends, post_pin_baseline, post_tag_run};
use session_sse::{get_session, sse_events};

use super::auth::{DashboardAuthLayer, SecurityConfig};
use super::server::DashboardState;

/// Build the `axum::Router` for the embedded web dashboard.
pub fn build_router(state: DashboardState) -> Router {
    let security = Arc::new(SecurityConfig {
        bearer_token: state.config.bearer_token.clone(),
        allowed_hosts: state.config.allowed_hosts.clone(),
        allowed_origins: state.config.allowed_origins.clone(),
        sse_ticket: (*state.sse_ticket).clone(),
        sse_sessions: Arc::clone(&state.sse_sessions),
        oidc: state.config.oidc.clone(),
    });

    Router::new()
        .route("/", get(serve_index))
        .route("/assets/{*path}", get(serve_asset))
        .route("/api/session", get(get_session))
        .route("/api/events", get(sse_events))
        .route("/api/runs", get(get_runs))
        .route("/api/runs/{id}/tag", post(post_tag_run))
        .route("/api/runs/{id}/pin-baseline", post(post_pin_baseline))
        .route("/api/history", get(get_history))
        .route("/api/trends", get(get_trends))
        .route("/api/scale", post(post_scale))
        .route("/api/pause", post(post_pause))
        .route("/api/resume", post(post_resume))
        .route("/api/stop", post(post_stop))
        .layer(DashboardAuthLayer { security })
        .with_state(state)
}
