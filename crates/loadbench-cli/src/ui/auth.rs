//! Dashboard authentication, `Host`/`Origin` validation, SSE session tickets, and CSRF guards.

mod middleware;
mod policy;
mod tickets;

pub(super) use middleware::DashboardAuthLayer;
pub(super) use policy::{
    SecurityConfig, SessionExpiry, csrf_forbidden_response, is_valid_csrf, json_error_response,
};
#[cfg(test)]
pub(super) use tickets::MAX_SSE_SESSION_TICKETS;
pub use tickets::SseTicketStore;
pub(super) use tickets::{sse_cookie_header, unix_now};
