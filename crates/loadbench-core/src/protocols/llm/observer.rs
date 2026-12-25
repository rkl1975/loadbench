//! SSE observer bridge feeding decoded LLM events into an [`LlmAccumulator`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{HeaderMap, StatusCode};

use crate::config::LlmProfile;
use crate::protocols::llm_request::LlmRequestEstimate;
use crate::protocols::llm_tools::{ToolSchemaSet, tool_call_is_valid};
use crate::protocols::sse::{SseEvent, SseObserver};

use super::accumulator::{LlmAccumulator, LlmCallOutcome};
use super::decoder::LlmDecoder;
use super::types::{
    LlmEvent, LlmStreamSpec, MAX_LLM_SSE_EVENT_BYTES, estimate_tokens, estimate_tokens_from_chars,
};

/// [`SseObserver`] that decodes every successful SSE event into an [`LlmAccumulator`].
pub struct LlmObserver {
    decoder: LlmDecoder,
    acc: LlmAccumulator,
    scratch: Vec<LlmEvent>,
    status: Option<StatusCode>,
    request_start: Option<Instant>,
    response_end: Option<Instant>,
    retry_after: Option<Duration>,
    tools: Option<Arc<ToolSchemaSet>>,
    estimated_input_tokens: u64,
}

impl LlmObserver {
    #[must_use]
    pub fn new(spec: &LlmStreamSpec) -> Self {
        Self {
            decoder: spec.decoder(),
            acc: LlmAccumulator::new(),
            scratch: Vec::new(),
            status: None,
            request_start: None,
            response_end: None,
            retry_after: None,
            tools: spec.tools.clone(),
            estimated_input_tokens: 0,
        }
    }

    /// Set the char/4 input-token estimate of the request body (used when the server reports
    /// no `prompt_tokens`).
    pub fn set_request_body(&mut self, body: &[u8]) {
        self.estimated_input_tokens = std::str::from_utf8(body).map_or_else(
            |_| estimate_tokens_from_chars(body.len() as u64),
            estimate_tokens,
        );
    }

    /// Build the outcome once the stream ended.
    #[must_use]
    // allow-public-api: used by llm_integration
    pub fn into_outcome(self, profile: LlmProfile, end: StreamEnd) -> LlmCallOutcome {
        self.outcome(profile, end)
    }

    /// Build the outcome from the state observed so far without consuming the observer.
    #[must_use]
    pub fn outcome(&self, profile: LlmProfile, end: StreamEnd) -> LlmCallOutcome {
        let headers_received = self.status.is_some();
        let status = self.status.map(|s| s.as_u16());
        let usage = (!self.acc.usage().is_empty()).then(|| *self.acc.usage());
        let emitted = self.acc.emitted_chars();
        let tool_calls = self.acc.tool_calls();
        let tool_calls_valid = tool_calls
            .iter()
            .filter(|c| tool_call_is_valid(self.tools.as_deref(), c))
            .count() as u64;
        LlmCallOutcome {
            profile,
            status,
            headers_received,
            request_start: self.request_start,
            response_end: matches!(end, StreamEnd::Completed)
                .then_some(self.response_end)
                .flatten(),
            arrivals: self.acc.arrivals().to_vec(),
            arrivals_dropped: self.acc.arrivals_dropped(),
            usage,
            emitted_chars: emitted,
            estimated_output_tokens: estimate_tokens_from_chars(emitted),
            estimated_input_tokens: self.estimated_input_tokens,
            finish_reason: self.acc.finish_reason().map(str::to_string),
            tool_calls,
            tool_calls_valid,
            content: self.acc.content().to_string(),
            aborted: matches!(end, StreamEnd::Failed | StreamEnd::Cancelled) && headers_received,
            timed_out: matches!(end, StreamEnd::TimedOut),
            cancelled: matches!(end, StreamEnd::Cancelled),
            rate_limited: status == Some(429),
            retry_after: self.retry_after,
            events_decoded: self.acc.events_decoded(),
            malformed_events: self.acc.malformed_events(),
            request: LlmRequestEstimate::default(),
            cost_nano_usd: 0,
            budget_refused: false,
            policy_refused: false,
        }
    }
}

/// How the underlying SSE stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    /// The stream ended normally.
    Completed,
    /// `timeouts.request` elapsed.
    TimedOut,
    /// Any other transport or protocol error.
    Failed,
    /// The call future was dropped before it finished.
    Cancelled,
}

impl SseObserver for LlmObserver {
    fn max_event_bytes(&self) -> usize {
        MAX_LLM_SSE_EVENT_BYTES
    }

    fn on_headers(&mut self, status: StatusCode, headers: &HeaderMap, request_start: Instant) {
        self.status = Some(status);
        self.request_start = Some(request_start);
        self.retry_after = headers
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(crate::engine::retry::parse_retry_after_seconds);
    }

    fn on_event(&mut self, event: &SseEvent) {
        // Error bodies (non-2xx) are not token streams.
        if !self.status.is_some_and(|s| s.is_success()) {
            return;
        }
        let ok = match std::str::from_utf8(&event.data) {
            Ok(data) => {
                let name = event
                    .event
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok());
                self.scratch.clear();
                let ok = self.decoder.decode(name, data, &mut self.scratch);
                for ev in self.scratch.drain(..) {
                    self.acc.apply(ev, event.arrival);
                }
                ok
            }
            Err(_) => false,
        };
        self.acc.note_event(ok);
    }

    fn on_stream_end(&mut self, at: Instant) {
        self.response_end = Some(at);
    }
}
