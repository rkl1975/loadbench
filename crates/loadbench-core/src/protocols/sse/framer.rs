use std::time::Instant;

use bytes::{BufMut, Bytes, BytesMut};

/// Maximum retained SSE events per [`SseStreamSummary`](super::SseStreamSummary) when `collect_events` is enabled.
pub const MAX_RETAINED_SSE_EVENTS: usize = 1_024;
/// Maximum retained SSE payload bytes per [`SseStreamSummary`](super::SseStreamSummary) when `collect_events` is enabled.
pub const MAX_RETAINED_SSE_BYTES: usize = 16 * 1024 * 1024;

/// Default cap on one SSE event: a buffered partial line plus the event's accumulated `data:`
/// parts (review round 2). A server that streams a larger event (or never terminates one) makes
/// [`SseFramer::overflowed`] true and the stream fails instead of growing memory per VU. Plain
/// SSE steps keep a generous cap (equal to [`MAX_RETAINED_SSE_BYTES`]); LLM streams use the
/// tighter [`SseObserver::max_event_bytes`](super::SseObserver::max_event_bytes) of their observer.
pub const MAX_SSE_EVENT_BYTES: usize = MAX_RETAINED_SSE_BYTES;

/// A single parsed Server-Sent Event with its exact `poll_frame()` arrival timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<Bytes>,
    pub data: Bytes,
    pub id: Option<Bytes>,
    pub retry_ms: Option<u64>,
    pub arrival: Instant,
}

/// Incremental, zero-copy WHATWG Server-Sent Events framer.
///
/// Scans `bytes::Bytes` chunks using `Bytes::slice` without allocating per-line `String`s
/// when fields fit within a single chunk. Only boundary-crossing partial lines/events are
/// buffered in `BytesMut`.
#[derive(Debug)]
pub struct SseFramer {
    buf: BytesMut,
    /// Number of leading bytes in `buf` already scanned for line terminators.
    scan_offset: usize,
    current_event: Option<Bytes>,
    current_data_parts: Vec<Bytes>,
    current_id: Option<Bytes>,
    current_retry_ms: Option<u64>,
    has_fields: bool,
    last_event_id: Option<Bytes>,
    /// Bytes of `current_data_parts` (plus separators) of the event being assembled.
    current_data_bytes: usize,
    /// Cap on one event (partial line + data parts); see [`MAX_SSE_EVENT_BYTES`].
    max_event_bytes: usize,
    /// Set once an event exceeded `max_event_bytes`; no further events are produced.
    overflowed: bool,
}

impl Default for SseFramer {
    fn default() -> Self {
        Self::with_max_event_bytes(MAX_SSE_EVENT_BYTES)
    }
}

impl SseFramer {
    /// Create a new empty [`SseFramer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a framer whose events (partial line + accumulated `data:` parts) are capped at
    /// `max_event_bytes`.
    #[must_use]
    pub fn with_max_event_bytes(max_event_bytes: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            scan_offset: 0,
            current_event: None,
            current_data_parts: Vec::new(),
            current_id: None,
            current_retry_ms: None,
            has_fields: false,
            last_event_id: None,
            current_data_bytes: 0,
            max_event_bytes,
            overflowed: false,
        }
    }

    /// `true` once an event (or an unterminated line) exceeded the framer's event size cap.
    /// The caller must fail the stream; the framer discards its buffered state and produces no
    /// further events.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// The event size cap of this framer.
    #[must_use]
    pub const fn max_event_bytes(&self) -> usize {
        self.max_event_bytes
    }

    /// Check the pending (partial line + data parts) size; on overflow drop all buffered state.
    fn check_overflow(&mut self) -> bool {
        if !self.overflowed
            && self.buf.len().saturating_add(self.current_data_bytes) > self.max_event_bytes
        {
            self.trip_overflow();
        }
        self.overflowed
    }

    fn trip_overflow(&mut self) {
        self.overflowed = true;
        self.buf = BytesMut::new();
        self.scan_offset = 0;
        self.current_data_parts = Vec::new();
        self.current_data_bytes = 0;
        self.current_event = None;
        self.current_id = None;
        self.has_fields = false;
    }

    /// Return the most recent `id:` value observed across events.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&Bytes> {
        self.last_event_id.as_ref()
    }

    /// Feed a `Bytes` chunk received at `arrival` (`Instant::now()` from `poll_frame()`)
    /// and return all complete [`SseEvent`]s parsed from it.
    pub fn push_chunk(&mut self, chunk: Bytes, arrival: Instant) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if chunk.is_empty() || self.overflowed {
            return events;
        }

        // Fast zero-copy path when no partial line is buffered: slice directly from `chunk`.
        if self.buf.is_empty() {
            let mut pos = 0usize;
            while let Ok((line_end, next_pos)) = find_line_end_from(&chunk, pos) {
                let line = chunk.slice(pos..line_end);
                if let Some(ev) = self.process_line(line, arrival) {
                    events.push(ev);
                }
                if self.check_overflow() {
                    return events;
                }
                pos = next_pos;
            }
            if pos < chunk.len() {
                if chunk.len() - pos > self.max_event_bytes {
                    // Never buffer an oversized partial line.
                    self.trip_overflow();
                    return events;
                }
                self.buf.extend_from_slice(&chunk[pos..]);
                self.scan_offset = if chunk.last() == Some(&b'\r') {
                    self.buf.len() - 1
                } else {
                    self.buf.len()
                };
                self.check_overflow();
            }
            return events;
        }

        // Boundary path: append to `buf`, scan only the unscanned suffix from `scan_offset`,
        // and freeze complete lines as zero-copy `Bytes` slices.
        self.buf.extend_from_slice(&chunk);
        loop {
            match find_line_end_from(&self.buf, self.scan_offset) {
                Ok((line_end, next_pos)) => {
                    let line_buf = self.buf.split_to(next_pos);
                    self.scan_offset = 0;
                    let line = line_buf.freeze().slice(..line_end);
                    if let Some(ev) = self.process_line(line, arrival) {
                        events.push(ev);
                    }
                    if self.check_overflow() {
                        return events;
                    }
                }
                Err(next_scan) => {
                    self.scan_offset = next_scan;
                    break;
                }
            }
        }
        self.check_overflow();

        events
    }

    /// Flush any trailing buffered line at EOF and dispatch a pending event if present.
    pub fn finish(&mut self, arrival: Instant) -> Option<SseEvent> {
        if self.overflowed {
            return None;
        }
        if !self.buf.is_empty() {
            self.scan_offset = 0;
            let rem = self.buf.split().freeze();
            if let Some(ev) = self.process_line(rem, arrival) {
                return Some(ev);
            }
        }
        self.dispatch_event(arrival)
    }

    fn process_line(&mut self, line: Bytes, arrival: Instant) -> Option<SseEvent> {
        if line.is_empty() {
            return self.dispatch_event(arrival);
        }
        // Comment line starting with ':'
        if line[0] == b':' {
            return None;
        }

        let (field, value) = match line.iter().position(|&b| b == b':') {
            Some(colon) => {
                let field = line.slice(..colon);
                let mut val_start = colon + 1;
                if val_start < line.len() && line[val_start] == b' ' {
                    val_start += 1;
                }
                (field, line.slice(val_start..))
            }
            None => (line, Bytes::new()),
        };

        match field.as_ref() {
            b"event" => {
                self.current_event = Some(value);
                self.has_fields = true;
            }
            b"data" => {
                self.current_data_bytes = self
                    .current_data_bytes
                    .saturating_add(value.len())
                    .saturating_add(usize::from(!self.current_data_parts.is_empty()));
                self.current_data_parts.push(value);
                self.has_fields = true;
            }
            b"id" => {
                if !value.contains(&0u8) {
                    self.current_id = Some(value.clone());
                    self.last_event_id = Some(value);
                }
                self.has_fields = true;
            }
            b"retry" => {
                if let Ok(s) = std::str::from_utf8(&value)
                    && let Ok(ms) = s.parse::<u64>()
                {
                    self.current_retry_ms = Some(ms);
                }
                self.has_fields = true;
            }
            _ => {}
        }

        None
    }

    fn dispatch_event(&mut self, arrival: Instant) -> Option<SseEvent> {
        if !self.has_fields && self.current_data_parts.is_empty() {
            return None;
        }

        let data = match self.current_data_parts.len() {
            0 => Bytes::new(),
            1 => self.current_data_parts.pop().expect("len == 1"),
            _ => {
                let total_len: usize = self
                    .current_data_parts
                    .iter()
                    .map(Bytes::len)
                    .sum::<usize>()
                    + self.current_data_parts.len()
                    - 1;
                let mut joined = BytesMut::with_capacity(total_len);
                for (i, part) in self.current_data_parts.drain(..).enumerate() {
                    if i > 0 {
                        joined.put_u8(b'\n');
                    }
                    joined.extend_from_slice(&part);
                }
                joined.freeze()
            }
        };

        let event = self.current_event.take();
        let id = self.current_id.take();
        let retry_ms = self.current_retry_ms.take();
        self.has_fields = false;
        self.current_data_bytes = 0;

        Some(SseEvent {
            event,
            data,
            id,
            retry_ms,
            arrival,
        })
    }
}

/// Find the end of the next line (`\r\n`, `\n`, or `\r`) starting at `start`.
/// Returns `Ok((line_len_without_eol, next_pos_after_eol))`, or `Err(next_scan_offset)`
/// when no complete terminator is available yet.
fn find_line_end_from(bytes: &[u8], start: usize) -> Result<(usize, usize), usize> {
    if start >= bytes.len() {
        return Err(bytes.len());
    }
    if let Some(rel) = bytes[start..]
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
    {
        let i = start + rel;
        if bytes[i] == b'\n' {
            return Ok((i, i + 1));
        }
        if i + 1 < bytes.len() {
            if bytes[i + 1] == b'\n' {
                return Ok((i, i + 2));
            }
            return Ok((i, i + 1));
        }
        // Wait for potential `\n` if `\r` is the very last byte in the buffer.
        return Err(i);
    }
    Err(bytes.len())
}
