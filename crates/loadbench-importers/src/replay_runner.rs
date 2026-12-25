//! Timestamp-paced traffic replay engine for `loadbench replay` (ADR-0013, #132).
//!
//! [`run_replay`] streams a recorded trace through [`crate::replay`], and fires event
//! `i` at `start + offset_i / speed` (open loop: a slow response never delays later events).
//!
//! # Safety defaults
//!
//! * **Credential stripping** (default): every header for which
//!   [`is_sensitive_header_name`](loadbench_core::safety::is_sensitive_header_name) is true
//!   (`authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `x-auth-token`,
//!   `x-otlp-key`, `anthropic-api-key`, `x-goog-api-key`, `private-token`, `x-csrf-token`,
//!   `x-xsrf-token`, and every `x-amz-*` / `x-ms-*` header) and every query parameter for which
//!   [`is_sensitive_query_param`](loadbench_core::safety::is_sensitive_query_param) is true
//!   (`key`, `api_key`, `token`, `access_token`, `sig`, the SigV4 `X-Amz-*` presign parameters, …)
//!   is removed, as is any `user:password@` URL userinfo. [`ReplayOptions::preserve_auth`]
//!   disables credential stripping. Method-override headers (`x-http-method-override`,
//!   `x-http-method`, `x-method-override`) and the `_method` query parameter are always dropped.
//! * **Mutation gate** (default): every method other than `GET`, `HEAD`, and `OPTIONS` (so
//!   `POST`/`PUT`/`PATCH`/`DELETE` and any custom verb) is skipped and counted unless
//!   [`ReplayOptions::allow_mutations`] is set.
//! * **Host rebasing** (default): every URL is rebased onto [`ReplayOptions::target`] keeping only
//!   path and query (a path prefix on the target is kept in front). With
//!   [`ReplayOptions::replay_recorded_hosts`] the recorded absolute URL is used instead.
//! * **SSRF**: every final URL passes
//!   [`SsrfPolicy::validate_url_pre_dns`](loadbench_core::safety::SsrfPolicy::validate_url_pre_dns)
//!   (scheme, `allow_hosts`, IP-literal CIDR rules) before it is sent, and the pool re-validates
//!   resolved addresses. Blocked requests are counted and never sent.
//! * `max_rps`: the [`MaxRpsLimiter`](loadbench_core::safety::MaxRpsLimiter) sheds over-ceiling
//!   events (counted as `policy_throttled`); [`ReplayOptions::max_in_flight`] bounds concurrent
//!   requests (dispatch waits for a slot, which shows up as dispatch lag).
//!
//! Hop-by-hop and framing headers (`host`, `content-length`, `connection`, `transfer-encoding`,
//! `accept-encoding`, ...) are never forwarded.

mod accum;
mod executor;
mod prepare;
mod types;

pub use executor::{run_replay, run_replay_file};
pub use prepare::{is_safe_method, prepare_request, rebase_url, strip_sensitive_query};
pub use types::{
    DEFAULT_MAX_IN_FLIGHT, ERROR_OVERFLOW_KEY, MAX_ERROR_COUNT_KEYS, MAX_REPLAY_SPEED,
    MIN_REPLAY_SPEED, PrepareCounters, PrepareOutcome, PreparedRequest, ReplayError, ReplayOptions,
    ReplaySummary,
};

#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

#[cfg(test)]
use http::Method;
#[cfg(test)]
use url::Url;

#[cfg(test)]
use crate::replay::{ReplayEvent, ReplayFormat};
#[cfg(test)]
use accum::{Accum, SlotGuard, allocate_slot, format_scrubbed_error, observe_replay_task_result};
#[cfg(test)]
use loadbench_core::safety::{MaxRpsLimiter, Redactor, SsrfPolicy};
#[cfg(test)]
use loadbench_core::transport::TransportError;
#[cfg(test)]
use loadbench_core::util::text::truncate_utf8;

#[cfg(test)]
#[path = "replay_runner_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "replay_runner_hardening_tests.rs"]
mod hardening_tests;
