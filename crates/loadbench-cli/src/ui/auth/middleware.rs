use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use loadbench_core::safety::Role;
use tower::{Layer, Service};

use super::super::oidc::{self, AuthenticatedRole};
use super::policy::{
    AuthFailure, SecurityConfig, SessionExpiry, is_public_asset_request, json_error_response,
    single_header,
};

#[derive(Clone)]
pub(in crate::ui) struct DashboardAuthLayer {
    pub(in crate::ui) security: Arc<SecurityConfig>,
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
pub(in crate::ui) struct DashboardAuthService<S> {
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
            let uri_authority = req.uri().authority().map(|a| a.as_str());
            let is_h2_or_h3 = matches!(
                req.version(),
                axum::http::Version::HTTP_2 | axum::http::Version::HTTP_3
            );
            let host_ok = match host {
                Some(v) => v.to_str().ok().is_some_and(|h| {
                    security.host_allowed(h)
                        && uri_authority.is_none_or(|auth| h.eq_ignore_ascii_case(auth))
                }),
                None if is_h2_or_h3 => {
                    uri_authority.is_some_and(|auth| security.host_allowed(auth))
                }
                None => false,
            };
            if !host_ok {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "missing or disallowed Host or :authority header",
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
