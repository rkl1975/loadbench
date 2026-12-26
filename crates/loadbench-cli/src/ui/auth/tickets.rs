use loadbench_core::util::crypto::constant_time_eq;

/// HttpOnly session cookie that authenticates `GET /api/events` for browsers
/// (`EventSource` cannot send an `Authorization` header). Issued by `GET /api/session`
/// only after the bearer check passed; never accepted on any other route.
pub const SSE_COOKIE_NAME: &str = "loadbench_sse";

/// Upper bound on concurrently valid per-OIDC-session SSE tickets.
pub(in crate::ui) const MAX_SSE_SESSION_TICKETS: usize = 4096;

/// Seconds since the Unix epoch (saturating; `0` if the clock is before 1970).
pub(in crate::ui) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Per-OIDC-session SSE tickets, each valid only until the `exp` of the bearer token that
/// minted it (the static `sse_ticket` is reserved for static-bearer / no-auth sessions).
#[derive(Default)]
pub struct SseTicketStore {
    pub(in crate::ui) tickets: std::sync::Mutex<Vec<(String, i64)>>,
}

impl SseTicketStore {
    /// Mint a fresh random ticket expiring at `exp` (Unix seconds). Expired tickets are
    /// pruned; when the store is full the soonest-expiring ticket is evicted.
    pub(in crate::ui) fn mint(&self, exp: i64, now: i64) -> String {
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

    /// Return `Some(exp)` when `value` matches a minted ticket that has not expired at `now`.
    pub(in crate::ui) fn expiry(&self, value: &str, now: i64) -> Option<i64> {
        let tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Constant-time compare across every live ticket (no early exit on a match).
        let (found, matched_exp) =
            tickets
                .iter()
                .fold((0u8, 0i64), |(found, out_exp), (ticket, exp)| {
                    let is_match =
                        constant_time_eq(value.as_bytes(), ticket.as_bytes()) & (*exp > now);
                    let mask = u8::from(is_match).wrapping_neg();
                    let exp_mask = i64::from(is_match).wrapping_neg();
                    (found | mask, (out_exp & !exp_mask) | (*exp & exp_mask))
                });
        (found != 0).then_some(matched_exp)
    }
}

/// `Set-Cookie` value for the SSE ticket: `Secure` when served over TLS, and `Max-Age`
/// when the ticket is bound to an expiring (OIDC) session.
pub(in crate::ui) fn sse_cookie_header(ticket: &str, secure: bool, max_age: Option<i64>) -> String {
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
