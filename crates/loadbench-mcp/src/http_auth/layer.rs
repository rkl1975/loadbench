use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{HeaderValue, Request, Response, StatusCode, Version, header};
use tower::{Layer, Service};

use super::config::HttpAuthConfig;
use super::mtls::MtlsPeerVerified;

/// Tower [`Layer`] enforcing `Host`, `Origin`, and Bearer/mTLS auth before invoking MCP handlers.
#[derive(Clone, Debug)]
pub struct HttpAuthLayer {
    config: Arc<HttpAuthConfig>,
}

impl HttpAuthLayer {
    pub fn new(config: HttpAuthConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }
}

impl<S> Layer<S> for HttpAuthLayer {
    type Service = HttpAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        HttpAuthService {
            inner,
            config: Arc::clone(&self.config),
        }
    }
}

/// Tower [`Service`] enforcing `Host`, `Origin`, and Bearer/mTLS auth.
#[derive(Clone, Debug)]
pub struct HttpAuthService<S> {
    inner: S,
    config: Arc<HttpAuthConfig>,
}

impl<S> Service<Request<Body>> for HttpAuthService<S>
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

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let config = Arc::clone(&self.config);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            // 1. Validate request authority (`Host` header and/or HTTP/2+ `:authority` pseudo-header).
            //    Reject with 403 Forbidden if missing, duplicated, mismatched, or not allowlisted.
            let mut host_vals = req.headers().get_all(header::HOST).iter();
            let uri_authority = req.uri().authority().map(|a| a.as_str());
            let is_h2_or_h3 = matches!(req.version(), Version::HTTP_2 | Version::HTTP_3);
            let host_ok = match (host_vals.next(), host_vals.next()) {
                (Some(_), Some(_)) => false,
                (Some(v), None) => v.to_str().ok().is_some_and(|h| {
                    config.host_allowed(h)
                        && uri_authority.is_none_or(|auth| h.eq_ignore_ascii_case(auth))
                }),
                (None, _) if is_h2_or_h3 => {
                    uri_authority.is_some_and(|auth| config.host_allowed(auth))
                }
                (None, _) => false,
            };
            if !host_ok {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "missing or disallowed Host header",
                    false,
                ));
            }

            // 2. Validate `Origin` header if present (403 Forbidden if duplicated or disallowed).
            let mut origin_vals = req.headers().get_all(header::ORIGIN).iter();
            let origin_ok = match (origin_vals.next(), origin_vals.next()) {
                (None, _) => true,
                (Some(v), None) => v.to_str().ok().is_some_and(|o| config.origin_allowed(o)),
                (Some(_), Some(_)) => false,
            };
            if !origin_ok {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "disallowed Origin header",
                    false,
                ));
            }

            // 3. Enforce Bearer token or mTLS authentication (401 Unauthorized).
            let has_bearer = config
                .bearer_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
            if has_bearer {
                let auth_ok = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|a| config.bearer_matches(a));
                if !auth_ok {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "missing or invalid bearer token",
                        true,
                    ));
                }
            } else if config.require_mtls {
                if req.extensions().get::<MtlsPeerVerified>().is_none() {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "client mTLS certificate required",
                        false,
                    ));
                }
            } else {
                return Ok(json_error_response(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "no authentication configured",
                    true,
                ));
            }

            inner.call(req).await
        })
    }
}

fn json_error_response(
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
