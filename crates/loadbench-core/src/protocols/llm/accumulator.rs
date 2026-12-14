//! Streaming token accumulator and per-call outcome types for LLM requests.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::config::LlmProfile;
use crate::protocols::llm_request::LlmRequestEstimate;

use super::types::{
    LlmEvent, LlmToolCall, LlmUsage, MAX_RETAINED_ARRIVALS, MAX_RETAINED_CONTENT_BYTES,
    MAX_TOOL_ARGUMENT_BYTES, MAX_TOOL_CALL_ID_BYTES, MAX_TOOL_CALLS, MAX_TOOL_NAME_BYTES,
    estimate_tokens_from_chars,
};

/// Which kind of token-bearing event arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenEventKind {
    Content,
    Reasoning,
    ToolCall,
}

/// Arrival record of one token-bearing event.
#[derive(Debug, Clone, Copy)]
pub struct TokenArrival {
    pub at: Instant,
    pub kind: TokenEventKind,
}

#[derive(Debug, Default, Clone)]
struct ToolCallAcc {
    id: Option<String>,
    name: String,
    arguments: String,
    truncated: bool,
}

/// Where a token count came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    /// Reported by the server in `usage`.
    Server,
    /// Estimated with [`estimate_tokens_from_chars`].
    Estimated,
}

/// Accumulates [`LlmEvent`]s for one response, timestamping each with its arrival `Instant`.
#[derive(Debug, Default)]
pub struct LlmAccumulator {
    arrivals: Vec<TokenArrival>,
    arrivals_dropped: u64,
    content: String,
    content_chars: u64,
    reasoning_chars: u64,
    tool_arg_chars: u64,
    tool_calls: BTreeMap<usize, ToolCallAcc>,
    finish_reason: Option<String>,
    usage: LlmUsage,
    events_decoded: u64,
    malformed_events: u64,
}

impl LlmAccumulator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one decoded event that arrived at `at`.
    pub fn apply(&mut self, ev: LlmEvent, at: Instant) {
        match ev {
            LlmEvent::Content(t) => {
                self.push_arrival(at, TokenEventKind::Content);
                self.content_chars += t.chars().count() as u64;
                let room = MAX_RETAINED_CONTENT_BYTES.saturating_sub(self.content.len());
                if room > 0 {
                    self.content.push_str(truncate_to_boundary(&t, room));
                }
            }
            LlmEvent::Reasoning(t) => {
                self.push_arrival(at, TokenEventKind::Reasoning);
                self.reasoning_chars += t.chars().count() as u64;
            }
            LlmEvent::ToolCall(d) => {
                if !self.tool_calls.contains_key(&d.index)
                    && self.tool_calls.len() >= MAX_TOOL_CALLS
                {
                    return;
                }
                let has_payload =
                    !d.arguments.is_empty() || d.name.as_deref().is_some_and(|n| !n.is_empty());
                if has_payload {
                    self.push_arrival(at, TokenEventKind::ToolCall);
                }
                self.tool_arg_chars += d.arguments.chars().count() as u64;
                if let Some(n) = &d.name {
                    self.tool_arg_chars += n.chars().count() as u64;
                }
                let acc = self.tool_calls.entry(d.index).or_default();
                if let Some(id) = d.id {
                    if id.len() > MAX_TOOL_CALL_ID_BYTES {
                        acc.truncated = true;
                    }
                    acc.id = Some(truncate_to_boundary(&id, MAX_TOOL_CALL_ID_BYTES).to_string());
                }
                if let Some(n) = d.name {
                    let room = MAX_TOOL_NAME_BYTES.saturating_sub(acc.name.len());
                    if n.len() > room {
                        acc.truncated = true;
                    }
                    if room > 0 {
                        acc.name.push_str(truncate_to_boundary(&n, room));
                    }
                }
                let room = MAX_TOOL_ARGUMENT_BYTES.saturating_sub(acc.arguments.len());
                if d.arguments.len() > room {
                    acc.truncated = true;
                }
                if room > 0 {
                    acc.arguments
                        .push_str(truncate_to_boundary(&d.arguments, room));
                }
            }
            LlmEvent::Finish(r) => self.finish_reason = Some(r),
            LlmEvent::Usage(u) => self.usage.merge(&u),
        }
    }

    fn push_arrival(&mut self, at: Instant, kind: TokenEventKind) {
        if self.arrivals.len() < MAX_RETAINED_ARRIVALS {
            self.arrivals.push(TokenArrival { at, kind });
        } else {
            self.arrivals_dropped += 1;
        }
    }

    /// Record that one SSE event decoded (or failed to decode).
    pub fn note_event(&mut self, decoded_ok: bool) {
        if decoded_ok {
            self.events_decoded += 1;
        } else {
            self.malformed_events += 1;
        }
    }

    /// Arrival instants of every content/reasoning/tool-call event, in order.
    #[must_use]
    pub fn arrivals(&self) -> &[TokenArrival] {
        &self.arrivals
    }

    /// Token events whose arrival was not retained because the cap was hit.
    #[must_use]
    pub const fn arrivals_dropped(&self) -> u64 {
        self.arrivals_dropped
    }

    /// Bounded copy of the assistant text.
    #[must_use]
    pub fn content(&self) -> &str {
        &self.content
    }

    /// Characters emitted so far: content + reasoning + tool call names/arguments.
    #[must_use]
    pub const fn emitted_chars(&self) -> u64 {
        self.content_chars + self.reasoning_chars + self.tool_arg_chars
    }

    #[must_use]
    pub fn finish_reason(&self) -> Option<&str> {
        self.finish_reason.as_deref()
    }

    #[must_use]
    pub const fn usage(&self) -> &LlmUsage {
        &self.usage
    }

    #[must_use]
    pub const fn events_decoded(&self) -> u64 {
        self.events_decoded
    }

    #[must_use]
    pub const fn malformed_events(&self) -> u64 {
        self.malformed_events
    }

    /// Assembled tool calls ordered by index (calls without a name are dropped).
    #[must_use]
    pub fn tool_calls(&self) -> Vec<LlmToolCall> {
        self.tool_calls
            .iter()
            .filter(|(_, c)| !c.name.is_empty())
            .map(|(i, c)| LlmToolCall {
                index: *i,
                id: c.id.clone(),
                name: c.name.clone(),
                arguments: c.arguments.clone(),
                arguments_truncated: c.truncated,
            })
            .collect()
    }

    /// Output tokens: server `completion_tokens` when reported, else `ceil(emitted_chars / 4)`.
    #[must_use]
    pub fn output_tokens(&self) -> (u64, TokenSource) {
        self.usage.completion_tokens.map_or_else(
            || {
                (
                    estimate_tokens_from_chars(self.emitted_chars()),
                    TokenSource::Estimated,
                )
            },
            |n| (n, TokenSource::Server),
        )
    }
}

fn truncate_to_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Everything known about one LLM request after it ended (cleanly or not).
///
/// Produced by `engine::llm_exec::run_llm_call`; consumed by telemetry (#113), the cost ledger
/// (#120) and the agentic loop (#117).
#[derive(Debug, Clone)]
pub struct LlmCallOutcome {
    pub profile: LlmProfile,
    /// HTTP status; `None` when no response headers arrived.
    pub status: Option<u16>,
    pub headers_received: bool,
    /// Instant response headers arrived is not tracked; `request_start` is the instant the
    /// request was handed to the transport after the dial (same origin as the SSE `ttfe`).
    pub request_start: Option<Instant>,
    /// Instant the response stream ended cleanly (right after the final `poll_frame()`);
    /// `None` when the stream failed, timed out or was cancelled.
    pub response_end: Option<Instant>,
    /// Arrival instants of content/reasoning/tool-call events (input to TTFT/ITL/TPOT).
    pub arrivals: Vec<TokenArrival>,
    pub arrivals_dropped: u64,
    /// Server-reported usage; `None` when the stream carried none.
    pub usage: Option<LlmUsage>,
    /// Characters of content + reasoning + tool call text emitted before the call ended.
    pub emitted_chars: u64,
    /// `ceil(emitted_chars / 4)`: the deterministic output-token fallback.
    pub estimated_output_tokens: u64,
    /// `ceil(request_body_chars / 4)`: the deterministic input-token fallback.
    pub estimated_input_tokens: u64,
    pub finish_reason: Option<String>,
    pub tool_calls: Vec<LlmToolCall>,
    /// How many of `tool_calls` passed argument validation against the spec's declared tool
    /// schemas (or, with none declared, parsed as a JSON object). See `protocols::llm_tools`.
    pub tool_calls_valid: u64,
    /// Bounded assistant text (for conversation history).
    pub content: String,
    /// Stream failed after headers arrived (transport error / cancelled mid-stream).
    pub aborted: bool,
    /// Request timeout elapsed (before or after headers).
    pub timed_out: bool,
    /// The call was dropped before it finished (run stop / graceful-stop deadline). When headers
    /// had arrived, `aborted` is also set.
    pub cancelled: bool,
    /// HTTP 429.
    pub rate_limited: bool,
    pub retry_after: Option<Duration>,
    pub events_decoded: u64,
    pub malformed_events: u64,
    /// Request-side facts (prompt `char/4` estimate, requested `max_tokens`, model), set by the
    /// LLM choke point from the outgoing body before dialing.
    pub request: LlmRequestEstimate,
    /// Estimated cost settled against the cost ledger for this call, exact nano-USD (#120).
    pub cost_nano_usd: u64,
    /// The cost ledger refused the call before dialing (cap reached); nothing was sent.
    pub budget_refused: bool,
    /// A safety policy refused the call before dialing (a step priced as loopback whose rendered
    /// URI targets a non-loopback host); nothing was sent. Unlike `budget_refused` this is a
    /// failed request (transport-error class), not a cost-cap stop.
    pub policy_refused: bool,
}

impl LlmCallOutcome {
    /// Outcome for a call that never produced a response.
    #[must_use]
    pub fn empty(profile: LlmProfile) -> Self {
        Self {
            profile,
            status: None,
            headers_received: false,
            request_start: None,
            response_end: None,
            arrivals: Vec::new(),
            arrivals_dropped: 0,
            usage: None,
            emitted_chars: 0,
            estimated_output_tokens: 0,
            estimated_input_tokens: 0,
            finish_reason: None,
            tool_calls: Vec::new(),
            tool_calls_valid: 0,
            content: String::new(),
            aborted: false,
            timed_out: false,
            cancelled: false,
            rate_limited: false,
            retry_after: None,
            events_decoded: 0,
            malformed_events: 0,
            request: LlmRequestEstimate::default(),
            cost_nano_usd: 0,
            budget_refused: false,
            policy_refused: false,
        }
    }

    /// Input tokens: server `usage.prompt_tokens` when reported, else the request body's
    /// deterministic `ceil(prompt_chars / 4)` estimate.
    #[must_use]
    pub fn prompt_tokens(&self) -> (u64, TokenSource) {
        self.usage.and_then(|u| u.prompt_tokens).map_or(
            (self.request.estimated_prompt_tokens, TokenSource::Estimated),
            |n| (n, TokenSource::Server),
        )
    }

    /// Output tokens (server value else char/4 estimate) and where they came from.
    #[must_use]
    pub fn output_tokens(&self) -> (u64, TokenSource) {
        self.usage.and_then(|u| u.completion_tokens).map_or(
            (self.estimated_output_tokens, TokenSource::Estimated),
            |n| (n, TokenSource::Server),
        )
    }

    /// Input tokens: server `prompt_tokens`, else the prompt-field `char/4` estimate
    /// ([`Self::prompt_tokens`], #116), else the whole-request-body `char/4` estimate (#113) when
    /// no prompt-bearing fields were recognised.
    #[must_use]
    pub fn input_tokens(&self) -> (u64, TokenSource) {
        match self.prompt_tokens() {
            (n, TokenSource::Server) => (n, TokenSource::Server),
            (n, TokenSource::Estimated) if n > 0 => (n, TokenSource::Estimated),
            _ => (self.estimated_input_tokens, TokenSource::Estimated),
        }
    }

    /// `true` when this call is charged `$0` and contributes no billable tokens: an HTTP `429`
    /// (decision D6) or a failure before response headers arrived (the server never accepted
    /// the request). Telemetry token totals and the cost ledger (#120) both key off this.
    #[must_use]
    pub fn is_unbilled(&self) -> bool {
        self.rate_limited || !self.headers_received
    }

    /// Input tokens that count towards token totals / cost: [`Self::input_tokens`], or `0` when
    /// [`Self::is_unbilled`].
    #[must_use]
    pub fn billable_input_tokens(&self) -> u64 {
        if self.is_unbilled() {
            0
        } else {
            self.input_tokens().0
        }
    }

    /// Time to first token: `request_start` to the first non-empty **content or reasoning**
    /// delta (tool-call deltas do not count; decoders never emit empty deltas).
    #[must_use]
    pub fn ttft(&self) -> Option<Duration> {
        let start = self.request_start?;
        self.arrivals
            .iter()
            .find(|a| matches!(a.kind, TokenEventKind::Content | TokenEventKind::Reasoning))
            .map(|a| a.at.saturating_duration_since(start))
    }

    /// End-to-end latency: `request_start` to the clean end of the response stream.
    #[must_use]
    pub fn e2e(&self) -> Option<Duration> {
        Some(
            self.response_end?
                .saturating_duration_since(self.request_start?),
        )
    }

    /// TTFT, ITL, TPOT and e2e for this call, all derived from `poll_frame()` arrival instants.
    ///
    /// * ITL: gaps between consecutive token-bearing arrivals (content, reasoning, tool call).
    /// * TPOT: `(e2e - ttft) / (output_tokens - 1)`, only for cleanly completed streams with a
    ///   TTFT and `output_tokens > 1` (`None` otherwise).
    #[must_use]
    pub fn timings(&self) -> crate::metrics::LlmCallTimings {
        let ttft = self.ttft();
        let e2e = self.e2e();
        let at: Vec<Instant> = self.arrivals.iter().map(|a| a.at).collect();
        let tpot = match (e2e, ttft) {
            (Some(e2e), Some(ttft)) => {
                crate::metrics::llm::time_per_output_token(e2e, ttft, self.output_tokens().0)
            }
            _ => None,
        };
        crate::metrics::LlmCallTimings {
            ttft,
            itl: crate::metrics::llm::inter_token_latencies(&at),
            tpot,
            e2e,
        }
    }
}
