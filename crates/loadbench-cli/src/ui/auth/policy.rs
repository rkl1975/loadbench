use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use loadbench_core::safety::Role;
use loadbench_core::util::crypto::constant_time_eq;

use super::super::oidc::UiOidcVerifier;
use super::tickets::{SSE_COOKIE_NAME, SseTicketStore, unix_now};

#[derive(Clone)]
pub(in crate::ui) struct SecurityConfig {
    pub(in crate::ui) bearer_token: Option<String>,
    pub(in crate::ui) allowed_hosts: Vec<String>,
    pub(in crate::ui) allowed_origins: Vec<String>,
    pub(in crate::ui) sse_ticket: String,
    pub(in crate::ui) sse_sessions: Arc<SseTicketStore>,
    pub(in crate::ui) oidc: Option<Arc<UiOidcVerifier>>,
}

/// `exp` (Unix seconds) of the OIDC bearer token that authenticated the request, if any.
#[derive(Clone, Copy, Debug)]
pub(in crate::ui) struct SessionExpiry(pub(in crate::ui) i64);

/// Why a request failed authentication / authorization.
pub(super) enum AuthFailure {
    /// HTTP 401 (`message` is token-free).
    Unauthorized(String),
    /// HTTP 403 (`message` is token-free).
    Forbidden(String),
}

impl SecurityConfig {
    fn static_bearer(&self) -> Option<&str> {
        self.bearer_token
            .as_deref()
            .filter(|t| !t.trim().is_empty())
    }

    /// Any credential is required on non-public routes.
    pub(super) fn auth_required(&self) -> bool {
        self.static_bearer().is_some() || self.oidc.is_some()
    }

    /// Resolve the caller's role: static `--bearer-token` (constant-time, `admin`) first,
    /// then OIDC verification; the SSE cookie authorizes `GET /api/events` only (`viewer`).
    /// The second value is the OIDC token's `exp`, when the caller authenticated via OIDC.
    pub(super) async fn resolve_role(
        &self,
        headers: &HeaderMap,
        sse_route: bool,
    ) -> Result<(Role, Option<i64>), AuthFailure> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let first = values.next();
        if values.next().is_some() {
            return Err(AuthFailure::Unauthorized(
                "multiple Authorization headers".to_string(),
            ));
        }
        let token = first
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, t)| t.trim())
            .filter(|t| !t.is_empty());
        if let Some(token) = token {
            if let Some(expected) = self.static_bearer()
                && constant_time_eq(expected.as_bytes(), token.as_bytes())
            {
                return Ok((Role::Admin, None));
            }
            if let Some(oidc) = &self.oidc {
                return match oidc.verify_with_expiry(token).await {
                    // An OIDC session without a usable `exp` gets an already-expired bound.
                    Ok((identity, exp)) => Ok((identity.role, Some(exp.unwrap_or(i64::MIN)))),
                    Err(err) if err.http_status() == 403 => Err(AuthFailure::Forbidden(
                        "token carries no recognized role (viewer|operator|admin)".to_string(),
                    )),
                    Err(_) => Err(AuthFailure::Unauthorized(
                        "invalid or expired bearer token".to_string(),
                    )),
                };
            }
            return Err(AuthFailure::Unauthorized(
                "missing or invalid bearer token".to_string(),
            ));
        }
        // EventSource cannot send headers: the SSE stream alone also accepts the
        // HttpOnly SameSite=Strict cookie minted by an authenticated /api/session.
        if first.is_none()
            && sse_route
            && let Some(exp) = self.sse_cookie_auth(headers)
        {
            return Ok((Role::Viewer, exp));
        }
        Err(AuthFailure::Unauthorized(
            "missing or invalid bearer token".to_string(),
        ))
    }

    pub(super) fn host_allowed(&self, host: &str) -> bool {
        let host = host.trim();
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    pub(super) fn origin_allowed(&self, origin: &str) -> bool {
        let origin = origin.trim();
        self.allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    }

    /// Return `Some(None)` for the static [`SSE_COOKIE_NAME`] ticket, or `Some(Some(exp))` for
    /// a per-session ticket whose OIDC token has not yet expired.
    fn sse_cookie_auth(&self, headers: &HeaderMap) -> Option<Option<i64>> {
        let now = unix_now();
        for value in headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| {
                pair.trim()
                    .strip_prefix(SSE_COOKIE_NAME)
                    .and_then(|rest| rest.strip_prefix('='))
            })
        {
            let value = value.trim();
            if !self.sse_ticket.is_empty()
                && constant_time_eq(value.as_bytes(), self.sse_ticket.as_bytes())
            {
                return Some(None);
            }
            if let Some(exp) = self.sse_sessions.expiry(value, now) {
                return Some(Some(exp));
            }
        }
        None
    }
}

/// Static, secret-free UI shell (`GET /`, `GET /assets/*`). Served without the bearer
/// token because a browser navigation cannot attach an `Authorization` header (the token
/// is handed to the page via the URL fragment, which never reaches the server).
pub(super) fn is_public_asset_request(method: &axum::http::Method, path: &str) -> bool {
    method == axum::http::Method::GET && (path == "/" || path.starts_with("/assets/"))
}

/// First value of `name` and whether it occurs more than once.
pub(super) fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &header::HeaderName,
) -> (Option<&'a HeaderValue>, bool) {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    (first, values.next().is_some())
}

pub(in crate::ui) fn json_error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    www_authenticate_bearer: bool,
) -> Response<Body> {
    let body = serde_json::json!({
        "error": code,
        "message": message,
    })
    .to_string();
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if www_authenticate_bearer {
        builder = builder.header(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub(in crate::ui) fn is_valid_csrf(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    !provided.is_empty() && constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

pub(in crate::ui) fn csrf_forbidden_response() -> Response<Body> {
    json_error_response(
        StatusCode::FORBIDDEN,
        "forbidden",
        "missing or invalid CSRF token",
        false,
    )
}
