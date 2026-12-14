use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use loadbench_core::config::ReplayFormat;

use super::parsers::{read_har, read_ndjson, read_otlp};
use super::types::{
    MAX_URL_BYTES, ReaderStats, ReplayEvent, ReplayLimits, ReplayReadError, detect_format,
};

/// Stream every [`ReplayEvent`] of the file at `path` into `sink`.
///
/// Rejects files larger than `limits.max_input_bytes` before reading. `sink` may return
/// [`ControlFlow::Break`] to stop early.
pub fn read_events_from_path(
    path: &Path,
    format: ReplayFormat,
    limits: &ReplayLimits,
    sink: &mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
) -> Result<ReaderStats, ReplayReadError> {
    let file = std::fs::File::open(path)?;
    read_events_from_file(file, format, limits, sink)
}

/// Stream every [`ReplayEvent`] from an already-open `file` into `sink`.
///
/// Sandboxed callers (the MCP `replay` tool) open the trace through a `cap-std` workspace
/// jail and pass the handle here, so the jailed file is never re-opened by path (no
/// check-then-open race on symlink swaps).
pub fn read_events_from_file(
    file: std::fs::File,
    format: ReplayFormat,
    limits: &ReplayLimits,
    sink: &mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
) -> Result<ReaderStats, ReplayReadError> {
    if let Ok(meta) = file.metadata()
        && meta.len() > limits.max_input_bytes
    {
        return Err(ReplayReadError::InputTooLarge {
            max_bytes: limits.max_input_bytes,
        });
    }
    read_events(file, format, limits, sink)
}

/// Stream every [`ReplayEvent`] from `reader` into `sink`.
///
/// `format == Auto` is resolved with [`detect_format`] on the first buffered bytes.
pub fn read_events<R: Read>(
    reader: R,
    format: ReplayFormat,
    limits: &ReplayLimits,
    sink: &mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
) -> Result<ReaderStats, ReplayReadError> {
    let counter = Arc::new(AtomicU64::new(0));
    let exceeded = Arc::new(AtomicBool::new(false));
    let guarded = GuardedRead {
        inner: reader,
        max: limits.max_input_bytes,
        read: Arc::clone(&counter),
        exceeded: Arc::clone(&exceeded),
    };
    let mut buffered = BufReader::with_capacity(64 * 1024, guarded);

    let format = if format == ReplayFormat::Auto {
        detect_format(buffered.fill_buf()?)
    } else {
        format
    };

    let mut collector = Collector::new(limits, sink);
    let result = match format {
        ReplayFormat::Har => read_har(&mut buffered, &mut collector),
        ReplayFormat::Otlp => read_otlp(&mut buffered, &mut collector),
        ReplayFormat::Ndjson | ReplayFormat::Auto => read_ndjson(&mut buffered, &mut collector),
    };

    let mut stats = collector.stats;
    stats.bytes_read = counter.load(Ordering::Relaxed);
    if exceeded.load(Ordering::Relaxed) {
        return Err(ReplayReadError::InputTooLarge {
            max_bytes: limits.max_input_bytes,
        });
    }
    match result {
        Ok(()) => Ok(stats),
        // The sink asked to stop or the record cap was hit: not a parse failure.
        Err(_) if collector.halted => Ok(stats),
        Err(err) => Err(err),
    }
}

/// Reader wrapper that fails once more than `max` bytes are requested from the inner source.
struct GuardedRead<R> {
    inner: R,
    max: u64,
    read: Arc<AtomicU64>,
    exceeded: Arc<AtomicBool>,
}

impl<R: Read> Read for GuardedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let so_far = self.read.load(Ordering::Relaxed);
        let allowed = self.max.saturating_sub(so_far).saturating_add(1);
        let take = usize::try_from(allowed)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.inner.read(&mut buf[..take])?;
        let total = so_far + n as u64;
        self.read.store(total, Ordering::Relaxed);
        if total > self.max {
            self.exceeded.store(true, Ordering::Relaxed);
            return Err(std::io::Error::other("replay input size limit exceeded"));
        }
        Ok(n)
    }
}

/// One record before normalization.
#[derive(Debug, Default)]
pub(super) struct RawRecord {
    pub(super) ts_nanos: Option<i128>,
    pub(super) method: Option<String>,
    pub(super) url: Option<String>,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Option<Vec<u8>>,
}

/// Normalizes raw records into events (offsets, validation, limits) and feeds the sink.
pub(super) struct Collector<'a> {
    pub(super) limits: &'a ReplayLimits,
    sink: &'a mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
    stats: ReaderStats,
    t0: Option<i128>,
    last_offset: Duration,
    /// Set when reading stopped on purpose (sink break or record cap).
    halted: bool,
}

impl<'a> Collector<'a> {
    fn new(
        limits: &'a ReplayLimits,
        sink: &'a mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
    ) -> Self {
        Self {
            limits,
            sink,
            stats: ReaderStats::default(),
            t0: None,
            last_offset: Duration::ZERO,
            halted: false,
        }
    }

    /// Count a record that failed to parse at all.
    pub(super) fn invalid(&mut self) -> ControlFlow<()> {
        if self.stats.records_read >= self.limits.max_records {
            self.stats.truncated = true;
            self.halted = true;
            return ControlFlow::Break(());
        }
        self.stats.records_read += 1;
        self.stats.skipped_invalid += 1;
        ControlFlow::Continue(())
    }

    /// Count a record that is valid but not replayable (for example a non-HTTP span).
    pub(super) fn filtered(&mut self) -> ControlFlow<()> {
        if self.stats.records_read >= self.limits.max_records {
            self.stats.truncated = true;
            self.halted = true;
            return ControlFlow::Break(());
        }
        self.stats.records_read += 1;
        self.stats.filtered += 1;
        ControlFlow::Continue(())
    }

    pub(super) fn push(&mut self, raw: RawRecord) -> ControlFlow<()> {
        if self.stats.records_read >= self.limits.max_records {
            self.stats.truncated = true;
            self.halted = true;
            return ControlFlow::Break(());
        }
        self.stats.records_read += 1;

        let (Some(ts), Some(method), Some(url)) = (raw.ts_nanos, raw.method, raw.url) else {
            self.stats.skipped_invalid += 1;
            return ControlFlow::Continue(());
        };
        let method = method.trim().to_ascii_uppercase();
        let url = url.trim().to_string();
        let method_ok = !method.is_empty()
            && method.len() <= 32
            && method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !method_ok || url.is_empty() || url.len() > MAX_URL_BYTES {
            self.stats.skipped_invalid += 1;
            return ControlFlow::Continue(());
        }

        let t0 = *self.t0.get_or_insert(ts);
        let raw_offset = ts.saturating_sub(t0).max(0);
        let mut offset = Duration::from_nanos(u64::try_from(raw_offset).unwrap_or(u64::MAX));
        if offset < self.last_offset {
            self.stats.out_of_order += 1;
            offset = self.last_offset;
        }
        self.last_offset = offset;

        let body = match raw.body {
            Some(b) if b.len() > self.limits.max_body_bytes => {
                self.stats.bodies_dropped += 1;
                None
            }
            Some(b) if b.is_empty() => None,
            other => other,
        };

        self.stats.events_emitted += 1;
        let flow = (self.sink)(ReplayEvent {
            offset,
            method,
            url,
            headers: raw.headers,
            body,
        });
        if flow.is_break() {
            self.halted = true;
        }
        flow
    }
}

fn parse_err(format: &'static str, err: impl fmt::Display) -> ReplayReadError {
    ReplayReadError::Parse {
        format,
        detail: err.to_string(),
    }
}

/// Map a `serde_json` error from a streaming pass to a [`ReplayReadError`].
pub(super) fn map_json_err(format: &'static str, err: serde_json::Error) -> ReplayReadError {
    if err.is_io() {
        ReplayReadError::Io(std::io::Error::other(err.to_string()))
    } else {
        parse_err(format, err)
    }
}

pub(super) const STOP: &str = "replay reader stopped";
