use axum::body::Body;
use axum::extract::Path as AxumPath;
use axum::http::{Response, StatusCode, header};
use axum::response::IntoResponse;

use super::super::auth::json_error_response;

const INDEX_HTML: &[u8] = include_bytes!("../assets/index.html");

pub(in crate::ui) fn embedded_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "index.html" => Some(("text/html; charset=utf-8", INDEX_HTML)),
        _ => None,
    }
}

pub(super) async fn serve_index() -> impl IntoResponse {
    serve_embedded_path("index.html")
}

pub(super) async fn serve_asset(AxumPath(path): AxumPath<String>) -> impl IntoResponse {
    serve_embedded_path(path.trim_start_matches('/'))
}

fn serve_embedded_path(path: &str) -> Response<Body> {
    match embedded_asset(path) {
        Some((mime, bytes)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, mime)
            .body(Body::from(bytes))
            .unwrap_or_else(|_| Response::new(Body::empty())),
        None => json_error_response(StatusCode::NOT_FOUND, "not_found", "asset not found", false),
    }
}
