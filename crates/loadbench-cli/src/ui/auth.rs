//! Dashboard authentication, `Host`/`Origin` validation, SSE session tickets, and CSRF guards.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use loadbench_core::safety::Role;
use subtle::ConstantTimeEq;
use tower::{Layer, Service};

use super::oidc::{self, AuthenticatedRole, UiOidcVerifier};

/// HttpOnly session cookie that authenticates `GET /api/events` for browsers
/// (`EventSource` cannot send an `Authorization` header). Issued by `GET /api/session`
/// only after the bearer check passed; never accepted on any other route.
pub const SSE_COOKIE_NAME: &str = "loadbench_sse";

/// Upper bound on concurrently valid per-OIDC-session SSE tickets.
pub(super) const MAX_SSE_SESSION_TICKETS: usize = 4096;

/// Seconds since the Unix epoch (saturating; `0` if the clock is before 1970).
pub(super) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Per-OIDC-session SSE tickets, each valid only until the `exp` of the bearer token that
/// minted it (the static `sse_ticket` is reserved for static-bearer / no-auth sessions).
#[derive(Default)]
pub struct SseTicketStore {
    pub(super) tickets: std::sync::Mutex<Vec<(String, i64)>>,
}

impl SseTicketStore {
    /// Mint a fresh random ticket expiring at `exp` (Unix seconds). Expired tickets are
    /// pruned; when the store is full the soonest-expiring ticket is evicted.
    pub(super) fn mint(&self, exp: i64, now: i64) -> String {
        let ticket = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tickets.retain(|(_, e)| *e > now);
        if tickets.len() >= MAX_SSE_SESSION_TICKETS
            && let Some(idx) = tickets
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, e))| *e)
                .map(|(i, _)| i)
        {
            tickets.swap_remove(idx);
        }
        tickets.push((ticket.clone(), exp));
        ticket
    }

    /// `true` when `value` is a minted ticket whose token has not expired at `now`.
    pub(super) fn is_valid(&self, value: &str, now: i64) -> bool {
        let tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Constant-time compare against every live ticket (no early exit on a match).
        tickets.iter().fold(false, |found, (ticket, exp)| {
            found | (constant_time_eq(value, ticket) & (*exp > now))
        })
    }
}

/// `Set-Cookie` value for the SSE ticket: `Secure` when served over TLS, and `Max-Age`
/// when the ticket is bound to an expiring (OIDC) session.
pub(super) fn sse_cookie_header(ticket: &str, secure: bool, max_age: Option<i64>) -> String {
    let mut cookie =
        format!("{SSE_COOKIE_NAME}={ticket}; Path=/api/events; HttpOnly; SameSite=Strict");
    if secure {
        cookie.push_str("; Secure");
    }
    if let Some(age) = max_age {
        cookie.push_str(&format!("; Max-Age={}", age.max(0)));
    }
    cookie
}

#[derive(Clone)]
pub(super) struct SecurityConfig {
    pub(super) bearer_token: Option<String>,
    pub(super) allowed_hosts: Vec<String>,
    pub(super) allowed_origins: Vec<String>,
    pub(super) sse_ticket: String,
    pub(super) sse_sessions: Arc<SseTicketStore>,
    pub(super) oidc: Option<Arc<UiOidcVerifier>>,
}

/// `exp` (Unix seconds) of the OIDC bearer token that authenticated the request, if any.
#[derive(Clone, Copy, Debug)]
pub(super) struct SessionExpiry(pub(super) i64);

/// Why a request failed authentication / authorization.
enum AuthFailure {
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
    fn auth_required(&self) -> bool {
        self.static_bearer().is_some() || self.oidc.is_some()
    }

    /// Resolve the caller's role: static `--bearer-token` (constant-time, `admin`) first,
    /// then OIDC verification; the SSE cookie authorizes `GET /api/events` only (`viewer`).
    /// The second value is the OIDC token's `exp`, when the caller authenticated via OIDC.
    async fn resolve_role(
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
                && constant_time_eq(expected, token)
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
        if first.is_none() && sse_route && self.sse_cookie_matches(headers) {
            return Ok((Role::Viewer, None));
        }
        Err(AuthFailure::Unauthorized(
            "missing or invalid bearer token".to_string(),
        ))
    }

    fn host_allowed(&self, host: &str) -> bool {
        let host = host.trim();
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    fn origin_allowed(&self, origin: &str) -> bool {
        let origin = origin.trim();
        self.allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    }

    /// `true` when a `Cookie` header carries the static [`SSE_COOKIE_NAME`] ticket or a
    /// per-session ticket whose OIDC token has not yet expired.
    fn sse_cookie_matches(&self, headers: &HeaderMap) -> bool {
        let now = unix_now();
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| {
                pair.trim()
                    .strip_prefix(SSE_COOKIE_NAME)
                    .and_then(|rest| rest.strip_prefix('='))
            })
            .any(|value| {
                let value = value.trim();
                (!self.sse_ticket.is_empty() && constant_time_eq(value, &self.sse_ticket))
                    || self.sse_sessions.is_valid(value, now)
            })
    }
}

/// Static, secret-free UI shell (`GET /`, `GET /assets/*`). Served without the bearer
/// token because a browser navigation cannot attach an `Authorization` header (the token
/// is handed to the page via the URL fragment, which never reaches the server).
fn is_public_asset_request(method: &axum::http::Method, path: &str) -> bool {
    method == axum::http::Method::GET && (path == "/" || path.starts_with("/assets/"))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

#[derive(Clone)]
pub(super) struct DashboardAuthLayer {
    pub(super) security: Arc<SecurityConfig>,
}

impl<S> Layer<S> for DashboardAuthLayer {
    type Service = DashboardAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        DashboardAuthService {
            inner,
            security: Arc::clone(&self.security),
        }
    }
}

#[derive(Clone)]
pub(super) struct DashboardAuthService<S> {
    inner: S,
    security: Arc<SecurityConfig>,
}

impl<S> Service<Request<Body>> for DashboardAuthService<S>
where
    S: Service<Request<Body>, Response = Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        let security = Arc::clone(&self.security);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            // Exactly one Host header, and at most one Origin header (400 otherwise), so a
            // proxy and the dashboard can never disagree about which value was checked.
            let (host, host_dup) = single_header(req.headers(), &header::HOST);
            let (origin, origin_dup) = single_header(req.headers(), &header::ORIGIN);
            if host_dup || origin_dup {
                let which = if host_dup { "Host" } else { "Origin" };
                return Ok(json_error_response(
                    StatusCode::BAD_REQUEST,
                    "duplicate_header",
                    &format!("multiple {which} headers"),
                    false,
                ));
            }
            let host_ok = host
                .and_then(|v| v.to_str().ok())
                .is_some_and(|h| security.host_allowed(h));
            if !host_ok {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "missing or disallowed Host header",
                    false,
                ));
            }

            if let Some(origin_val) = origin {
                let origin_ok = origin_val
                    .to_str()
                    .ok()
                    .is_some_and(|o| security.origin_allowed(o));
                if !origin_ok {
                    return Ok(json_error_response(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        "disallowed Origin header",
                        false,
                    ));
                }
            }

            let role = if security.auth_required()
                && !is_public_asset_request(req.method(), req.uri().path())
            {
                let sse_route =
                    req.method() == axum::http::Method::GET && req.uri().path() == "/api/events";
                let role = match security.resolve_role(req.headers(), sse_route).await {
                    Ok((role, exp)) => {
                        if let Some(exp) = exp {
                            req.extensions_mut().insert(SessionExpiry(exp));
                        }
                        role
                    }
                    Err(AuthFailure::Unauthorized(msg)) => {
                        return Ok(json_error_response(
                            StatusCode::UNAUTHORIZED,
                            "unauthorized",
                            &msg,
                            true,
                        ));
                    }
                    Err(AuthFailure::Forbidden(msg)) => {
                        return Ok(json_error_response(
                            StatusCode::FORBIDDEN,
                            "forbidden",
                            &msg,
                            false,
                        ));
                    }
                };
                let required = oidc::required_role(req.method());
                if role < required {
                    return Ok(json_error_response(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        &format!(
                            "role '{role}' may not {} {} (requires '{required}' or higher)",
                            req.method(),
                            req.uri().path()
                        ),
                        false,
                    ));
                }
                role
            } else {
                // No credential configured (loopback-only dashboard): full local control.
                Role::Admin
            };
            req.extensions_mut().insert(AuthenticatedRole(role));

            inner.call(req).await
        })
    }
}

/// First value of `name` and whether it occurs more than once.
fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &header::HeaderName,
) -> (Option<&'a HeaderValue>, bool) {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    (first, values.next().is_some())
}

pub(super) fn json_error_response(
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

pub(super) fn is_valid_csrf(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    !provided.is_empty() && constant_time_eq(provided, expected)
}

pub(super) fn csrf_forbidden_response() -> Response<Body> {
    json_error_response(
        StatusCode::FORBIDDEN,
        "forbidden",
        "missing or invalid CSRF token",
        false,
    )
}
