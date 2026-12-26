use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, Response, header};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use loadbench_core::safety::Role;
use serde::Serialize;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use super::super::auth::{SessionExpiry, sse_cookie_header, unix_now};
use super::super::oidc::AuthenticatedRole;
use super::super::server::DashboardState;

#[derive(Serialize)]
struct SessionControls {
    scale: bool,
    pause: bool,
    stop: bool,
}

#[derive(Serialize)]
struct SessionResponse {
    /// Caller's resolved role (`viewer` | `operator` | `admin`).
    role: &'static str,
    csrf_token: String,
    policy_max_rps: Option<u64>,
    policy_max_in_flight: Option<u64>,
    mode: &'static str,
    run_id: Option<String>,
    controls: SessionControls,
}

pub(super) async fn get_session(
    State(state): State<DashboardState>,
    role: Option<axum::Extension<AuthenticatedRole>>,
    expiry: Option<axum::Extension<SessionExpiry>>,
) -> Response<Body> {
    let role = role.map_or(Role::Admin, |axum::Extension(AuthenticatedRole(r))| r);
    let can_control = role >= Role::Operator;
    let policy_max_rps = state.policy_max_rps().await;
    let run_id = state.live_metrics.read().await.run_id.clone();
    let mut res = Json(SessionResponse {
        role: role.as_str(),
        csrf_token: (*state.csrf_token).clone(),
        policy_max_rps,
        policy_max_in_flight: state.config.policy.max_in_flight,
        mode: state.mode.as_str(),
        run_id,
        controls: SessionControls {
            scale: can_control,
            pause: can_control,
            stop: can_control,
        },
    })
    .into_response();
    // Reaching this handler means Host/Origin (and bearer, when configured) passed.
    // OIDC sessions get a per-session ticket bound to the token's `exp` (never the static
    // ticket, which does not expire); static-bearer / no-auth sessions keep the static one.
    let secure = state.config.tls.is_some();
    let cookie = match expiry {
        Some(axum::Extension(SessionExpiry(exp))) => {
            let now = unix_now();
            let remaining = exp.saturating_sub(now);
            (remaining > 0).then(|| {
                let ticket = state.sse_sessions.mint(exp, now);
                sse_cookie_header(&ticket, secure, Some(remaining))
            })
        }
        None => Some(sse_cookie_header(&state.sse_ticket, secure, None)),
    };
    if let Some(value) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        res.headers_mut().insert(header::SET_COOKIE, value);
    }
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

struct ExpiringStream<S> {
    inner: Pin<Box<S>>,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    expired: bool,
}

impl<S: tokio_stream::Stream> tokio_stream::Stream for ExpiringStream<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.expired {
            return Poll::Ready(None);
        }
        if let Some(deadline) = self.deadline.as_mut()
            && deadline.as_mut().poll(cx).is_ready()
        {
            self.expired = true;
            return Poll::Ready(None);
        }
        self.inner.as_mut().poll_next(cx)
    }
}

pub(super) async fn sse_events(
    State(state): State<DashboardState>,
    expiry: Option<axum::Extension<SessionExpiry>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let (deadline, expired) = match expiry {
        None => (None, false),
        Some(axum::Extension(SessionExpiry(exp))) => {
            if exp <= 0 {
                (None, true)
            } else {
                let exp_time = UNIX_EPOCH.checked_add(Duration::from_secs(exp as u64));
                match exp_time.and_then(|t| t.duration_since(SystemTime::now()).ok()) {
                    Some(rem) if !rem.is_zero() => {
                        let capped = rem.min(Duration::from_secs(86_400 * 365 * 10));
                        (Some(Box::pin(tokio::time::sleep(capped))), false)
                    }
                    _ => (None, true),
                }
            }
        }
    };

    let initial = state.live_metrics.read().await.clone();
    let rx = state.events_tx.subscribe();

    let initial_stream = tokio_stream::once(Ok(Event::default()
        .event("metrics")
        .data(serde_json::to_string(&initial).unwrap_or_else(|_| "{}".to_string()))));

    let live_stream = BroadcastStream::new(rx).filter_map(|res| match res {
        Ok(ev) => Some(Ok(Event::default()
            .event("metrics")
            .data(serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string())))),
        Err(_) => None,
    });

    let stream = ExpiringStream {
        inner: Box::pin(initial_stream.chain(live_stream)),
        deadline,
        expired,
    };

    Sse::new(stream).keep_alive(KeepAlive::default())
}
